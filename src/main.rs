use anyhow::{Context, Result};
use clap::Parser;
use pcap::{Capture, Device};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags, TcpPacket};
use pnet::packet::Packet;
use pnet::transport::{transport_channel, TransportChannelType};
use std::net::{IpAddr, Ipv4Addr};

const DEFAULT_SEVERITY: u32 = 3;

#[derive(Parser, Debug)]
#[command(author, version, about = "Kill TCP connections already in progress", long_about = None)]
struct Args {
    /// Network interface to listen on
    #[arg(short, long)]
    interface: Option<String>,

    /// Severity level 1
    #[arg(short = '1', conflicts_with_all = ["sev2", "sev3", "sev4", "sev5", "sev6", "sev7", "sev8", "sev9"])]
    sev1: bool,

    /// Severity level 2
    #[arg(short = '2', conflicts_with_all = ["sev1", "sev3", "sev4", "sev5", "sev6", "sev7", "sev8", "sev9"])]
    sev2: bool,

    /// Severity level 3
    #[arg(short = '3', conflicts_with_all = ["sev1", "sev2", "sev4", "sev5", "sev6", "sev7", "sev8", "sev9"])]
    sev3: bool,

    /// Severity level 4
    #[arg(short = '4', conflicts_with_all = ["sev1", "sev2", "sev3", "sev5", "sev6", "sev7", "sev8", "sev9"])]
    sev4: bool,

    /// Severity level 5
    #[arg(short = '5', conflicts_with_all = ["sev1", "sev2", "sev3", "sev4", "sev6", "sev7", "sev8", "sev9"])]
    sev5: bool,

    /// Severity level 6
    #[arg(short = '6', conflicts_with_all = ["sev1", "sev2", "sev3", "sev4", "sev5", "sev7", "sev8", "sev9"])]
    sev6: bool,

    /// Severity level 7
    #[arg(short = '7', conflicts_with_all = ["sev1", "sev2", "sev3", "sev4", "sev5", "sev6", "sev8", "sev9"])]
    sev7: bool,

    /// Severity level 8
    #[arg(short = '8', conflicts_with_all = ["sev1", "sev2", "sev3", "sev4", "sev5", "sev6", "sev7", "sev9"])]
    sev8: bool,

    /// Severity level 9
    #[arg(short = '9', conflicts_with_all = ["sev1", "sev2", "sev3", "sev4", "sev5", "sev6", "sev7", "sev8"])]
    sev9: bool,

    /// BPF filter expression
    #[arg(trailing_var_arg = true)]
    filter: Vec<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if args.filter.is_empty() {
        eprintln!("Error: filter expression required");
        std::process::exit(1);
    }

    let severity = if args.sev1 {
        1
    } else if args.sev2 {
        2
    } else if args.sev3 {
        3
    } else if args.sev4 {
        4
    } else if args.sev5 {
        5
    } else if args.sev6 {
        6
    } else if args.sev7 {
        7
    } else if args.sev8 {
        8
    } else if args.sev9 {
        9
    } else {
        DEFAULT_SEVERITY
    };
    let filter = args.filter.join(" ");

    // Get interface
    let device = if let Some(ref intf) = args.interface {
        Device::list()?
            .into_iter()
            .find(|d| d.name == *intf)
            .context(format!("Interface '{}' not found", intf))?
    } else {
        Device::lookup()?.context("No default device found")?
    };

    let interface_name = device.name.clone();

    eprintln!(
        "listening on {} [{}]",
        interface_name,
        filter
    );

    // Set up packet capture
    let mut cap = Capture::from_device(device)?
        .promisc(true)
        .snaplen(64)
        .timeout(512)
        .open()?;

    cap.filter(&filter, true)?;

    // Create transport channel once for sending RST packets
    let protocol = TransportChannelType::Layer3(IpNextHeaderProtocols::Tcp);
    let (mut tx, _) = transport_channel(1024, protocol)
        .context("Failed to create transport channel")?;

    // Process packets
    loop {
        match cap.next_packet() {
            Ok(packet) => {
                if let Err(e) = handle_packet(packet.data, severity, &mut tx) {
                    eprintln!("Error handling packet: {}", e);
                }
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                eprintln!("Error capturing packet: {}", e);
                break;
            }
        }
    }

    Ok(())
}

fn handle_packet(data: &[u8], severity: u32, tx: &mut pnet::transport::TransportSender) -> Result<()> {
    // Parse Ethernet frame
    let eth_packet = EthernetPacket::new(data).context("Invalid Ethernet packet")?;

    if eth_packet.get_ethertype() != EtherTypes::Ipv4 {
        return Ok(());
    }

    // Parse IPv4 packet
    let ipv4_packet = Ipv4Packet::new(eth_packet.payload()).context("Invalid IPv4 packet")?;

    if ipv4_packet.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        return Ok(());
    }

    // Parse TCP packet
    let tcp_packet = TcpPacket::new(ipv4_packet.payload()).context("Invalid TCP packet")?;

    // Skip SYN, FIN, or RST packets
    let flags = tcp_packet.get_flags();
    if (flags & (TcpFlags::SYN | TcpFlags::FIN | TcpFlags::RST)) != 0 {
        return Ok(());
    }

    let src_ip = ipv4_packet.get_source();
    let dst_ip = ipv4_packet.get_destination();
    let src_port = tcp_packet.get_source();
    let dst_port = tcp_packet.get_destination();
    let seq = tcp_packet.get_acknowledgement();
    let window = tcp_packet.get_window() as u32;

    // Print connection info
    let ctext = format!("{}:{} > {}:{}", src_ip, src_port, dst_ip, dst_port);

    // Send RST packets
    for i in 0..severity {
        let seq_num = seq.wrapping_add(i * window);

        if let Err(e) = send_rst(tx, dst_ip, src_ip, dst_port, src_port, seq_num) {
            eprintln!("Error sending RST: {}", e);
        }

        eprintln!("{}: R {}:{}(0) win 0", ctext, seq_num, seq_num);
    }

    Ok(())
}

fn send_rst(
    tx: &mut pnet::transport::TransportSender,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
) -> Result<()> {

    // Build TCP RST packet
    let mut tcp_buffer = vec![0u8; 20]; // TCP header size
    let mut tcp_packet = MutableTcpPacket::new(&mut tcp_buffer).context("Failed to create TCP packet")?;

    tcp_packet.set_source(src_port);
    tcp_packet.set_destination(dst_port);
    tcp_packet.set_sequence(seq);
    tcp_packet.set_acknowledgement(0);
    tcp_packet.set_data_offset(5); // 5 * 4 = 20 bytes
    tcp_packet.set_flags(TcpFlags::RST);
    tcp_packet.set_window(0);
    tcp_packet.set_urgent_ptr(0);

    // Calculate TCP checksum
    let checksum = pnet::packet::tcp::ipv4_checksum(
        &tcp_packet.to_immutable(),
        &src_ip,
        &dst_ip,
    );
    tcp_packet.set_checksum(checksum);

    // Build IPv4 packet
    let ip_total_length = 20 + tcp_buffer.len();
    let mut ip_buffer = vec![0u8; ip_total_length];
    let mut ip_packet = MutableIpv4Packet::new(&mut ip_buffer).context("Failed to create IP packet")?;

    ip_packet.set_version(4);
    ip_packet.set_header_length(5); // 5 * 4 = 20 bytes
    ip_packet.set_total_length(ip_total_length as u16);
    ip_packet.set_ttl(64);
    ip_packet.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
    ip_packet.set_source(src_ip);
    ip_packet.set_destination(dst_ip);
    ip_packet.set_payload(&tcp_buffer);

    // Calculate IP checksum
    let checksum = pnet::packet::ipv4::checksum(&ip_packet.to_immutable());
    ip_packet.set_checksum(checksum);

    // Send the complete IPv4 packet
    tx.send_to(ip_packet.to_immutable(), IpAddr::V4(dst_ip))
        .context("Failed to send packet")?;

    Ok(())
}
