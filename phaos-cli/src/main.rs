use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "phaos", about = "phaos: post-quantum secure connection-oriented TCP/IP replacement")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Bind a UDP socket and print each received payload (plain text).
    Listen {
        /// Port to bind.
        #[arg(long)]
        port: u16,
    },
    /// Send a message to an address as a phaos frame.
    Send {
        /// Destination address (e.g. 127.0.0.1:8080).
        #[arg(long)]
        to: SocketAddr,
        /// Message to send.
        #[arg(long)]
        message: String,
        /// Receiver's X25519 public key (hex).
        #[arg(long)]
        receiver_x_pub: String,
        /// Receiver's ML-KEM-768 encapsulation key (hex).
        #[arg(long)]
        receiver_kem_ek: String,
    },
    /// Measure round-trip latency (loopback) or print a simulated speed-of-light floor.
    Bench {
        /// Mode: loopback | socl-sim
        #[arg(long, value_parser = ["loopback", "socl-sim"])]
        mode: String,
        /// Number of iterations.
        #[arg(long, default_value = "100", value_parser = clap::value_parser!(u32).range(1..=100_000))]
        iters: u32,
        /// Distance in meters for the simulated speed-of-light floor.
        #[arg(long, default_value = "100000")]
        distance_m: u64,
    },
}

/// Replace control characters (and ESC/ANSI sequences) with '?' so that
/// attacker-controlled plaintext printed by `phaos listen` cannot inject
/// terminal escape sequences.
fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c,
                    '\u{200B}'..='\u{200F}' |  // zero-width spaces/joiners/directional marks
                    '\u{202A}'..='\u{202E}' |  // bidi embeddings/overrides
                    '\u{2060}'..='\u{2064}' |  // word joiners / invisible separators
                    '\u{FEFF}'..='\u{FEFF}' |  // BOM / zero-width no-break space
                    '\u{FFF9}'..='\u{FFFB}'    // functional-use area
                )
            { '?' } else { c }
        })
        .collect()
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Listen { port } => cmd_listen(port).await,
        Cmd::Send { to, message, receiver_x_pub, receiver_kem_ek } => {
            cmd_send(to, message, receiver_x_pub, receiver_kem_ek).await
        }
        Cmd::Bench { mode, iters, distance_m } => cmd_bench(&mode, iters as usize, distance_m).await,
    }
}

async fn cmd_listen(port: u16) {
    use tokio::net::UdpSocket;
    use phaos_cli::commands;

    // Ephemeral v1 keypair — generated per invocation, never persisted.
    let server = phaos_crypto::ServerKeys::generate();
    let x_pub = server.x25519_public();
    let kem_ek = server.kem_ek_bytes();
    println!("x25519_pub_hex={}", commands::hex_encode(&x_pub));
    println!("kem_ek_hex={}", commands::hex_encode(&kem_ek));
    eprintln!("listening on 127.0.0.1:{} ... (ephemeral keys; public material printed above)", port);

    let socket = UdpSocket::bind(("127.0.0.1", port)).await.expect("bind");
    loop {
        match commands::handle_once_unwrapped(&socket, &server).await {
            Ok(Some((text, _from))) => println!("{}", sanitize(&text)),
            Ok(None) => {}
            Err(_) => {}
        }
    }
}

async fn cmd_send(to: SocketAddr, message: String, receiver_x_pub: String, receiver_kem_ek: String) {
    use tokio::net::UdpSocket;
    use phaos_cli::commands;

    let x_pub_bytes = commands::hex_bytes(&receiver_x_pub).unwrap_or_else(|e| {
        eprintln!("error: invalid --receiver-x-pub hex: {e}");
        std::process::exit(2);
    });
    let x_pub: [u8; 32] = x_pub_bytes.try_into().unwrap_or_else(|_| {
        eprintln!("error: --receiver-x-pub must be 32 bytes (64 hex chars)");
        std::process::exit(2);
    });
    let kem_ek = commands::hex_bytes(&receiver_kem_ek).unwrap_or_else(|e| {
        eprintln!("error: invalid --receiver-kem-ek hex: {e}");
        std::process::exit(2);
    });

    let datagram = commands::build_datagram(&message, 1, 0, &x_pub, &kem_ek).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    socket.send_to(&datagram, to).await.expect("send");
}

async fn cmd_bench(mode: &str, iters: usize, distance_m: u64) {
    match mode {
        "loopback" => {
            use tokio::net::UdpSocket;
            use phaos_cli::commands;

            // Ephemeral receiver keypair for the bench process.
            let server = phaos_crypto::ServerKeys::generate();
            let x_pub = server.x25519_public();
            let kem_ek = server.kem_ek_bytes();

            let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                loop {
                    let _ = commands::handle_once(&listener, &server).await;
                }
            });
            let mut lat = Vec::with_capacity(iters);
            for _ in 0..iters {
                let start = Instant::now();
                let _ = commands::client_roundtrip(addr, "bench-ping", &x_pub, &kem_ek).await;
                lat.push(start.elapsed().as_secs_f64() * 1e6); // µs
            }
            task.abort();
            lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
            if lat.is_empty() {
                println!("mode=loopback iters=0 (no iterations)");
                return;
            }
            let p50 = lat[lat.len() / 2];
            let p99 = lat[(lat.len() as f64 * 0.99).min(lat.len() as f64 - 1.0) as usize];
            let total: f64 = lat.iter().sum();
            let throughput = iters as f64 / (total / 1e6);
            println!("mode=loopback iters={}", iters);
            println!("phaos p50={:.1}us p99={:.1}us mean={:.1}us throughput={:.1} msg/s", p50, p99, total / iters as f64, throughput);

            // TCP loopback baseline (std::net::TcpStream), same sample count.
            let (tcp_p50, tcp_p99, tcp_mean, tcp_throughput) = tcp_loopback(iters);
            println!("tcp   p50={:.1}us p99={:.1}us mean={:.1}us throughput={:.1} msg/s", tcp_p50, tcp_p99, tcp_mean, tcp_throughput);

            // Simulated speed-of-light floor for the given distance (not a measured result).
            let c = 299_792_458.0_f64;
            let one_way_s = distance_m as f64 / c;
            println!("distance_m={}  simulated speed-of-light floor (simulated, NOT a measured result)", distance_m);
            println!("one-way floor = {:.1} µs   round-trip floor = {:.1} µs (c = 299,792,458 m/s)", one_way_s * 1e6, one_way_s * 2.0 * 1e6);
        }
        "socl-sim" => {
            let c = 299_792_458.0_f64;
            let one_way_s = distance_m as f64 / c;
            println!("mode=socl-sim (simulated, not a measured result)");
            println!("distance_m={}  one-way floor = {:.1} µs  round-trip floor = {:.1} µs (c = 299,792,458 m/s)", distance_m, one_way_s * 1e6, one_way_s * 2.0 * 1e6);
        }
        _ => unreachable!(),
    }
}

/// TCP loopback comparison using std::net::TcpStream (same sample count as phaos).
fn tcp_loopback(iters: usize) -> (f64, f64, f64, f64) {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Instant;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp listener");
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 64];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).is_err() { break; }
                    }
                }
            }
        }
    });
    let mut stream = TcpStream::connect(addr).expect("connect");
    let msg = b"bench-ping";
    let mut lat = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        stream.write_all(msg).unwrap();
        let mut buf = [0u8; 64];
        let mut got = 0usize;
        while got < msg.len() {
            let n = stream.read(&mut buf[got..]).unwrap();
            if n == 0 { break; }
            got += n;
        }
        lat.push(start.elapsed().as_secs_f64() * 1e6);
    }
    drop(stream);
    let _ = server.join();
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if lat.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let p50 = lat[lat.len() / 2];
    let p99 = lat[(lat.len() as f64 * 0.99).min(lat.len() as f64 - 1.0) as usize];
    let total: f64 = lat.iter().sum();
    let throughput = iters as f64 / (total / 1e6);
    (p50, p99, total / iters as f64, throughput)
}
