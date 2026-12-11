use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
use std::ffi::CString;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;

// 這三個常數就是防火牆規則中的固定條件。
// 集中定義可避免「建立規則」與「清理規則」寫成不同內容。
const CONTAINER_SUBNET: &str = "10.200.1.0/24";
const FIREWALL_CHAIN: &str = "MINI-CONTAINER";
const HOST_VETH: &str = "veth-host";

// 在 host namespace 執行 iptables。
// mini-container 必須由 root 執行，所以這個 child process 會繼承 CAP_NET_ADMIN。
// table 為 None 時使用預設的 filter table；Some("nat") 時則加上 `-t nat`。
fn iptables(table: Option<&str>, args: &[&str]) -> std::io::Result<()> {
    let mut command = Command::new("iptables");
    if let Some(table) = table {
        command.args(["-t", table]);
    }

    let output = command.args(args).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "iptables {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

// 找出 host 對外的 IPv4 介面，而不是把 enX0 寫死。
// 例如 `ip -4 route show default` 會回傳：
// `default via 172.31.32.1 dev enX0 ...`，我們取 `dev` 後面的 enX0。
pub(crate) fn default_uplink_interface() -> std::io::Result<String> {
    let output = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(
            "Unable to read the default IPv4 route",
        ));
    }

    let route = String::from_utf8_lossy(&output.stdout);
    let words: Vec<&str> = route.split_whitespace().collect();
    let Some(dev_index) = words.iter().position(|word| *word == "dev") else {
        return Err(std::io::Error::other(
            "Default IPv4 route has no output interface",
        ));
    };
    let Some(interface) = words.get(dev_index + 1) else {
        return Err(std::io::Error::other(
            "Default IPv4 route has no interface after dev",
        ));
    };

    Ok((*interface).to_owned())
}

// 最佳努力地移除本程式建立的規則。
// `while ... is_ok()` 會刪除所有相同規則，避免前一次程式被中斷後留下重複規則。
// 清理時刻意忽略「規則不存在」的錯誤，使 cleanup 可以重複呼叫。
fn cleanup_firewall_rules(uplink: &str) {
    // 等價清理指令（uplink 例如 enX0）：
    // iptables -t nat -D POSTROUTING -s 10.200.1.0/24 -o <uplink> -j MASQUERADE
    // iptables -D FORWARD -j MINI-CONTAINER
    // iptables -F MINI-CONTAINER
    // iptables -X MINI-CONTAINER
    let nat_rule = [
        "-D",
        "POSTROUTING",
        "-s",
        CONTAINER_SUBNET,
        "-o",
        uplink,
        "-j",
        "MASQUERADE",
    ];
    while iptables(Some("nat"), &nat_rule).is_ok() {}

    let forward_jump = ["-D", "FORWARD", "-j", FIREWALL_CHAIN];
    while iptables(None, &forward_jump).is_ok() {}

    let _ = iptables(None, &["-F", FIREWALL_CHAIN]);
    let _ = iptables(None, &["-X", FIREWALL_CHAIN]);
}

// 這個 struct 是 Rust 的 RAII guard：只要它還存在，防火牆規則就保留；
// 離開 scope 時 Drop 會自動呼叫 cleanup。這樣 parent 無論正常 return 或因 `?`
// 提早 return，都不會忘記移除規則。
pub(crate) struct FirewallRules {
    uplink: String,
}

impl FirewallRules {
    pub(crate) fn install(uplink: String) -> std::io::Result<Self> {
        // Recover from a previous interrupted run before installing our own rules.
        cleanup_firewall_rules(&uplink);

        // 把安裝步驟放入 closure：任一步驟失敗時，下面能統一執行 cleanup。
        let result = (|| {
            // 等價 iptables 指令（<uplink> 會由 default_uplink_interface() 動態取得）：
            // iptables -N MINI-CONTAINER
            // iptables -A MINI-CONTAINER -s 10.200.1.0/24 -i veth-host -o <uplink> -j ACCEPT
            // iptables -A MINI-CONTAINER -d 10.200.1.0/24 -i <uplink> -o veth-host \
            //   -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
            // iptables -A MINI-CONTAINER -j RETURN
            // iptables -I FORWARD 1 -j MINI-CONTAINER
            // iptables -t nat -A POSTROUTING -s 10.200.1.0/24 -o <uplink> -j MASQUERADE

            // 專用 chain 讓 mini-container 規則與 Docker 等其他規則分隔。
            iptables(None, &["-N", FIREWALL_CHAIN])?;

            // 容器主動往外送：veth-host -> uplink。
            iptables(
                None,
                &[
                    "-A",
                    FIREWALL_CHAIN,
                    "-s",
                    CONTAINER_SUBNET,
                    "-i",
                    HOST_VETH,
                    "-o",
                    &uplink,
                    "-j",
                    "ACCEPT",
                ],
            )?;

            // Internet 回覆容器：只接受 conntrack 已知的回程封包。
            // 這就是 ESTABLISHED,RELATED，避免 Internet 任意主動連進 container。
            iptables(
                None,
                &[
                    "-A",
                    FIREWALL_CHAIN,
                    "-d",
                    CONTAINER_SUBNET,
                    "-i",
                    &uplink,
                    "-o",
                    HOST_VETH,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ],
            )?;

            // 沒有命中上面兩條時，回到 FORWARD 的後續 chain（例如 Docker）。
            iptables(None, &["-A", FIREWALL_CHAIN, "-j", "RETURN"])?;

            // 插在 FORWARD 第一條，確保 FORWARD 的預設 DROP 前能先處理容器流量。
            iptables(None, &["-I", "FORWARD", "1", "-j", FIREWALL_CHAIN])?;

            // 容器的 10.200.1.2 是私有 IP；MASQUERADE 將來源改成 uplink 的 host IP，
            // Internet 回覆才知道送回這台 host。
            iptables(
                Some("nat"),
                &[
                    "-A",
                    "POSTROUTING",
                    "-s",
                    CONTAINER_SUBNET,
                    "-o",
                    &uplink,
                    "-j",
                    "MASQUERADE",
                ],
            )?;
            Ok(())
        })();

        if let Err(error) = result {
            cleanup_firewall_rules(&uplink);
            return Err(error);
        }

        Ok(Self { uplink })
    }
}

impl Drop for FirewallRules {
    fn drop(&mut self) {
        // 這裡不回傳 Result，因為 Drop 不能把錯誤交給呼叫者。
        // cleanup_firewall_rules 會盡力移除我們管理的規則。
        cleanup_firewall_rules(&self.uplink);
    }
}

#[repr(C)]
#[derive(Default)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

fn append_attr(buff: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
    let attr = libc::rtattr {
        rta_len: (std::mem::size_of::<libc::rtattr>() + data.len()) as u16,
        rta_type: attr_type,
    };

    let attr_bytes = unsafe {
        std::slice::from_raw_parts(
            &attr as *const libc::rtattr as *const u8,
            std::mem::size_of::<libc::rtattr>(),
        )
    };

    buff.extend_from_slice(attr_bytes);
    buff.extend_from_slice(data);

    // Netlink Attribute 必須以 4 bytes 對齊
    buff.resize((buff.len() + 3) & !3, 0);
}

fn send_netlink_request(buff: &[u8]) -> std::io::Result<()> {
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };

    if raw_fd == -1 {
        return Err(std::io::Error::last_os_error());
    }

    // OwnedFd 在離開 scope 時自動 close()
    let sock_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut kernel_addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };

    kernel_addr.nl_family = libc::AF_NETLINK as u16;
    kernel_addr.nl_pid = 0;
    kernel_addr.nl_groups = 0;

    let sent = unsafe {
        libc::sendto(
            sock_fd.as_raw_fd(),
            buff.as_ptr().cast(),
            buff.len(),
            0,
            (&kernel_addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };

    if sent == -1 {
        return Err(std::io::Error::last_os_error());
    }

    if sent as usize != buff.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "Incomplete Netlink send",
        ));
    }

    println!("Sent {} bytes to Kernel", sent);

    let mut recv_buf = [0u8; 4096];

    let received = unsafe {
        libc::recv(
            sock_fd.as_raw_fd(),
            recv_buf.as_mut_ptr().cast(),
            recv_buf.len(),
            0,
        )
    };

    if received == -1 {
        return Err(std::io::Error::last_os_error());
    }

    println!("Received {} bytes from Kernel", received);

    let header_size = std::mem::size_of::<libc::nlmsghdr>();

    if (received as usize) < header_size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Netlink response too short",
        ));
    }

    let response_header =
        unsafe { std::ptr::read_unaligned(recv_buf.as_ptr().cast::<libc::nlmsghdr>()) };

    println!("Response type: {}", response_header.nlmsg_type);
    println!("Response length: {}", response_header.nlmsg_len);

    if response_header.nlmsg_type != libc::NLMSG_ERROR as u16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Unexpected Netlink response",
        ));
    }

    let msg_len = response_header.nlmsg_len as usize;

    if msg_len < header_size + std::mem::size_of::<i32>() || msg_len > received as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid Netlink ACK length",
        ));
    }

    let error = i32::from_ne_bytes(recv_buf[header_size..header_size + 4].try_into().unwrap());

    if error != 0 {
        return Err(std::io::Error::from_raw_os_error(-error));
    }

    println!("Kernel ACK: success!");

    Ok(())
}

pub(crate) fn move_veth_to_netns(ifname: &str, child_pid: libc::pid_t) -> std::io::Result<()> {
    // 1. 取得 Host Namespace 裡的介面 index
    let name = CString::new(ifname).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid interface name")
    })?;

    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };

    if ifindex == 0 {
        return Err(std::io::Error::last_os_error());
    }

    // 2. Netlink Header
    let mut header = libc::nlmsghdr {
        nlmsg_len: 0,
        nlmsg_type: libc::RTM_NEWLINK,
        nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };

    let mut buff = Vec::<u8>::new();

    let header_bytes = unsafe {
        std::slice::from_raw_parts(
            (&header as *const libc::nlmsghdr).cast::<u8>(),
            std::mem::size_of::<libc::nlmsghdr>(),
        )
    };
    buff.extend_from_slice(header_bytes);

    // 3. 指定要移動的介面
    let mut info: libc::ifinfomsg = unsafe { std::mem::zeroed() };

    info.ifi_family = libc::AF_UNSPEC as u8;
    info.ifi_index = ifindex as i32;

    let info_bytes = unsafe {
        std::slice::from_raw_parts(
            (&info as *const libc::ifinfomsg).cast::<u8>(),
            std::mem::size_of::<libc::ifinfomsg>(),
        )
    };
    buff.extend_from_slice(info_bytes);

    // 4. 指定目標 Network Namespace 的 Process PID
    append_attr(&mut buff, libc::IFLA_NET_NS_PID, &child_pid.to_ne_bytes());

    // 5. 回填 Message 長度
    header.nlmsg_len = buff.len() as u32;
    buff[0..4].copy_from_slice(&header.nlmsg_len.to_ne_bytes());

    println!(
        "Moving {} (ifindex {}) to PID {} NetNS",
        ifname, ifindex, child_pid
    );

    // 6. 傳送給 Kernel，檢查 ACK
    send_netlink_request(&buff)
}

pub struct VethGuard;

impl VethGuard {
    pub fn new() -> std::io::Result<Self> {
        setup_veth_pair()?;
        Ok(Self)
    }
}

impl Drop for VethGuard {
    fn drop(&mut self) {
        let result = std::process::Command::new("ip")
            .args(["link", "delete", "veth-host"])
            .output();

        match result {
            Ok(output) => {
                if !output.status.success() {
                    eprintln!(
                        "VethGuard cleanup: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
            Err(e) => {
                eprintln!("VethGuard drop error: {}", e);
            }
        }
    }
}

pub(crate) fn setup_veth_pair() -> std::io::Result<()> {
    let mut header = libc::nlmsghdr {
        nlmsg_len: 0,
        nlmsg_type: libc::RTM_NEWLINK,
        nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL)
            as u16,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };

    let mut buff: Vec<u8> = Vec::new();

    // nlmsghdr
    let header_bytes = unsafe {
        std::slice::from_raw_parts(
            (&header as *const libc::nlmsghdr).cast::<u8>(),
            std::mem::size_of::<libc::nlmsghdr>(),
        )
    };
    buff.extend_from_slice(header_bytes);

    // ifinfomsg
    let info: libc::ifinfomsg = unsafe { std::mem::zeroed() };

    let info_bytes = unsafe {
        std::slice::from_raw_parts(
            (&info as *const libc::ifinfomsg).cast::<u8>(),
            std::mem::size_of::<libc::ifinfomsg>(),
        )
    };
    buff.extend_from_slice(info_bytes);

    // veth-host
    append_attr(&mut buff, libc::IFLA_IFNAME, b"veth-host\0");

    // IFLA_LINKINFO
    let linkinfo_start = buff.len();

    let linkinfo = libc::rtattr {
        rta_len: 0,
        rta_type: libc::IFLA_LINKINFO,
    };

    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&linkinfo as *const libc::rtattr).cast::<u8>(),
            std::mem::size_of::<libc::rtattr>(),
        )
    };
    buff.extend_from_slice(bytes);

    // IFLA_INFO_KIND = "veth"
    append_attr(&mut buff, libc::IFLA_INFO_KIND, b"veth\0");

    // IFLA_INFO_DATA
    let info_data_start = buff.len();

    let info_data = libc::rtattr {
        rta_len: 0,
        rta_type: libc::IFLA_INFO_DATA,
    };

    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&info_data as *const libc::rtattr).cast::<u8>(),
            std::mem::size_of::<libc::rtattr>(),
        )
    };
    buff.extend_from_slice(bytes);

    // VETH_INFO_PEER
    let peer_start = buff.len();

    const VETH_INFO_PEER: u16 = 1;

    let peer_attr = libc::rtattr {
        rta_len: 0,
        rta_type: VETH_INFO_PEER,
    };

    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&peer_attr as *const libc::rtattr).cast::<u8>(),
            std::mem::size_of::<libc::rtattr>(),
        )
    };
    buff.extend_from_slice(bytes);

    // Peer ifinfomsg
    let peer_info: libc::ifinfomsg = unsafe { std::mem::zeroed() };

    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&peer_info as *const libc::ifinfomsg).cast::<u8>(),
            std::mem::size_of::<libc::ifinfomsg>(),
        )
    };
    buff.extend_from_slice(bytes);

    // Peer name
    append_attr(&mut buff, libc::IFLA_IFNAME, b"veth-cont\0");

    // 回填 nested attribute lengths
    let peer_len = (buff.len() - peer_start) as u16;
    buff[peer_start..peer_start + 2].copy_from_slice(&peer_len.to_ne_bytes());

    let info_data_len = (buff.len() - info_data_start) as u16;
    buff[info_data_start..info_data_start + 2].copy_from_slice(&info_data_len.to_ne_bytes());

    let linkinfo_len = (buff.len() - linkinfo_start) as u16;
    buff[linkinfo_start..linkinfo_start + 2].copy_from_slice(&linkinfo_len.to_ne_bytes());

    // 回填 Netlink Message Length
    header.nlmsg_len = buff.len() as u32;
    buff[0..4].copy_from_slice(&header.nlmsg_len.to_ne_bytes());

    assert_eq!(buff.len(), 104);

    send_netlink_request(&buff)
}

pub(crate) fn setup_loopback() -> std::io::Result<()> {
    let sock_fd = socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::empty(),
        None,
    )?;
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };

    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;

    let ret = unsafe { libc::ioctl(sock_fd.as_raw_fd(), libc::SIOCGIFFLAGS, &mut ifr) };

    if ret == -1 {
        return Err(std::io::Error::last_os_error());
    }

    let flags = unsafe { ifr.ifr_ifru.ifru_flags };

    println!("lo flags: {:#x}", flags);

    let new_flags = flags | libc::IFF_UP as libc::c_short;

    println!("lo new flags: {:#x}", new_flags);

    ifr.ifr_ifru.ifru_flags = new_flags;

    let ret = unsafe { libc::ioctl(sock_fd.as_raw_fd(), libc::SIOCSIFFLAGS, &mut ifr) };
    if ret == -1 {
        return Err(std::io::Error::last_os_error());
    }

    Ok(())
}

pub(crate) fn add_ipv4_address(ifname: &str, ip: Ipv4Addr, prefix_len: u8) -> std::io::Result<()> {
    if prefix_len > 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid IPv4 prefix length",
        ));
    }

    // 1. Interface name -> ifindex
    let name = CString::new(ifname).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid interface name")
    })?;

    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };

    if ifindex == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut buff = Vec::<u8>::new();

    // 2. Netlink Header
    let mut header = libc::nlmsghdr {
        nlmsg_len: 0,
        nlmsg_type: libc::RTM_NEWADDR,
        nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL)
            as u16,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };

    let header_bytes = unsafe {
        std::slice::from_raw_parts(
            (&header as *const libc::nlmsghdr).cast::<u8>(),
            std::mem::size_of::<libc::nlmsghdr>(),
        )
    };
    buff.extend_from_slice(header_bytes);

    // 3. IPv4 Address Information
    let info = libc::ifaddrmsg {
        ifa_family: libc::AF_INET as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: 0,
        ifa_scope: libc::RT_SCOPE_UNIVERSE,
        ifa_index: ifindex,
    };

    let info_bytes = unsafe {
        std::slice::from_raw_parts(
            (&info as *const libc::ifaddrmsg).cast::<u8>(),
            std::mem::size_of::<libc::ifaddrmsg>(),
        )
    };
    buff.extend_from_slice(info_bytes);

    // 4. IFA_LOCAL = IPv4 Address
    append_attr(&mut buff, libc::IFA_LOCAL, &ip.octets());

    // On a broadcast interface, IFA_ADDRESS is the peer-visible address and
    // must accompany IFA_LOCAL. Omitting it leaves neighbour/ARP behaviour
    // incomplete even though the local address appears to have been added.
    append_attr(&mut buff, libc::IFA_ADDRESS, &ip.octets());

    // 5. Update nlmsg_len
    header.nlmsg_len = buff.len() as u32;

    buff[0..4].copy_from_slice(&header.nlmsg_len.to_ne_bytes());

    println!(
        "Adding {}/{} to {} (ifindex {})",
        ip, prefix_len, ifname, ifindex
    );

    // 6. Send to Kernel and check ACK
    send_netlink_request(&buff)
}

pub(crate) fn set_interface_up(ifname: &str) -> std::io::Result<()> {
    // 1. 取得目前 NetNS 中的 Interface Index
    let name = CString::new(ifname).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid interface name")
    })?;

    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };

    if ifindex == 0 {
        return Err(std::io::Error::last_os_error());
    }

    // 2. 建立 Netlink Header
    let mut header = libc::nlmsghdr {
        nlmsg_len: 0,
        nlmsg_type: libc::RTM_NEWLINK,
        nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };

    let mut buff = Vec::<u8>::new();

    let header_bytes = unsafe {
        std::slice::from_raw_parts(
            (&header as *const libc::nlmsghdr).cast::<u8>(),
            std::mem::size_of::<libc::nlmsghdr>(),
        )
    };

    buff.extend_from_slice(header_bytes);

    // 3. 建立 ifinfomsg
    let mut info: libc::ifinfomsg = unsafe { std::mem::zeroed() };

    info.ifi_family = libc::AF_UNSPEC as u8;
    info.ifi_index = ifindex as i32;

    // 核心：將介面設為 UP
    info.ifi_flags = libc::IFF_UP as u32;
    info.ifi_change = libc::IFF_UP as u32;

    let info_bytes = unsafe {
        std::slice::from_raw_parts(
            (&info as *const libc::ifinfomsg).cast::<u8>(),
            std::mem::size_of::<libc::ifinfomsg>(),
        )
    };

    buff.extend_from_slice(info_bytes);

    // 4. 更新 Message Length
    header.nlmsg_len = buff.len() as u32;

    buff[0..4].copy_from_slice(&header.nlmsg_len.to_ne_bytes());

    println!("Setting {} (ifindex {}) UP", ifname, ifindex);

    // 5. 送給 Kernel 並檢查 ACK
    send_netlink_request(&buff)
}

pub(crate) fn set_interface_mac(ifname: &str, mac: [u8; 6]) -> std::io::Result<()> {
    let name = CString::new(ifname).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid interface name")
    })?;

    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if ifindex == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut header = libc::nlmsghdr {
        nlmsg_len: 0,
        nlmsg_type: libc::RTM_NEWLINK,
        nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };

    let mut buff = Vec::<u8>::new();
    let header_bytes = unsafe {
        std::slice::from_raw_parts(
            (&header as *const libc::nlmsghdr).cast::<u8>(),
            std::mem::size_of::<libc::nlmsghdr>(),
        )
    };
    buff.extend_from_slice(header_bytes);

    let mut info: libc::ifinfomsg = unsafe { std::mem::zeroed() };
    info.ifi_family = libc::AF_UNSPEC as u8;
    info.ifi_index = ifindex as i32;
    let info_bytes = unsafe {
        std::slice::from_raw_parts(
            (&info as *const libc::ifinfomsg).cast::<u8>(),
            std::mem::size_of::<libc::ifinfomsg>(),
        )
    };
    buff.extend_from_slice(info_bytes);

    append_attr(&mut buff, libc::IFLA_ADDRESS, &mac);

    header.nlmsg_len = buff.len() as u32;
    buff[0..4].copy_from_slice(&header.nlmsg_len.to_ne_bytes());

    println!(
        "Setting {} (ifindex {}) MAC to {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        ifname, ifindex, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );

    send_netlink_request(&buff)
}

pub(crate) fn add_default_route(ifname: &str, gateway: Ipv4Addr) -> std::io::Result<()> {
    let name = CString::new(ifname).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid interface name")
    })?;

    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };

    if ifindex == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let header = libc::nlmsghdr {
        nlmsg_len: 0,
        nlmsg_type: libc::RTM_NEWROUTE,
        nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL)
            as u16,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };

    let mut buff = Vec::<u8>::new();

    let header_bytes = unsafe {
        std::slice::from_raw_parts(
            (&header as *const libc::nlmsghdr).cast::<u8>(),
            std::mem::size_of::<libc::nlmsghdr>(),
        )
    };

    buff.extend_from_slice(header_bytes);

    // Routing message
    let route = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: libc::RT_TABLE_MAIN,
        rtm_protocol: libc::RTPROT_STATIC,
        rtm_scope: libc::RT_SCOPE_UNIVERSE,
        rtm_type: libc::RTN_UNICAST,
        rtm_flags: 0,
    };

    let route_bytes = unsafe {
        std::slice::from_raw_parts(
            (&route as *const RtMsg).cast::<u8>(),
            std::mem::size_of::<RtMsg>(),
        )
    };

    buff.extend_from_slice(route_bytes);

    // Next-hop Gateway
    append_attr(&mut buff, libc::RTA_GATEWAY, &gateway.octets());

    // Output Interface
    append_attr(&mut buff, libc::RTA_OIF, &ifindex.to_ne_bytes());

    let length = buff.len() as u32;
    buff[0..4].copy_from_slice(&length.to_ne_bytes());

    println!("Adding default route via {} dev {}", gateway, ifname);

    send_netlink_request(&buff)
}
