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
    },
    /// Measure round-trip latency (loopback) or print a simulated speed-of-light floor.
    Bench {
        /// Mode: loopback | socl-sim
        #[arg(long, value_parser = ["loopback", "socl-sim"])]
        mode: String,
        /// Number of iterations.
        #[arg(long, default_value = "100")]
        iters: usize,
        /// Distance in km (socl-sim only).
        #[arg(long, default_value = "100")]
        distance_km: f64,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Listen { port } => cmd_listen(port).await,
        Cmd::Send { to, message } => cmd_send(to, message).await,
        Cmd::Bench { mode, iters, distance_km } => cmd_bench(&mode, iters, distance_km).await,
    }
}

async fn cmd_listen(port: u16) {
    use tokio::net::UdpSocket;
    let socket = UdpSocket::bind(("127.0.0.1", port)).await.expect("bind");
    eprintln!("listening on 127.0.0.1:{} ...", port);
    loop {
        if let Some((text, _from)) = phaos_cli::commands::handle_once_unwrapped(&socket).await.unwrap() {
            println!("{}", text);
        }
    }
}

async fn cmd_send(to: SocketAddr, message: String) {
    use tokio::net::UdpSocket;
    let datagram = phaos_cli::commands::build_datagram(&message, 1, 0).expect("build datagram");
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    socket.send_to(&datagram, to).await.expect("send");
}

async fn cmd_bench(mode: &str, iters: usize, distance_km: f64) {
    match mode {
        "loopback" => {
            use tokio::net::UdpSocket;
            let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                loop {
                    let _ = phaos_cli::commands::handle_once(&listener).await;
                }
            });
            let mut lat = Vec::with_capacity(iters);
            for _ in 0..iters {
                let start = Instant::now();
                let _ = phaos_cli::commands::client_roundtrip(addr, "bench-ping").await;
                lat.push(start.elapsed().as_secs_f64() * 1e6); // µs
            }
            task.abort();
            lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let p50 = lat[lat.len() / 2];
            let p99 = lat[(lat.len() as f64 * 0.99).min(lat.len() as f64 - 1.0) as usize];
            let total: f64 = lat.iter().sum();
            let throughput = iters as f64 / (total / 1e6);
            println!("mode=loopback iters={}", iters);
            println!("p50={:.1}us p99={:.1}us mean={:.1}us throughput={:.1} msg/s", p50, p99, total / iters as f64, throughput);
        }
        "socl-sim" => {
            // Simulated speed-of-light floor in fiber optic (~2.0e8 m/s).
            let c_fiber = 2.0e8;
            let one_way = distance_km * 1000.0 / c_fiber * 1e6; // µs
            let roundtrip = one_way * 2.0;
            println!("mode=socl-sim (simulated, not a measured result)");
            println!("distance={:.1} km  one-way floor = {:.1} µs (fiber c≈2.0e8 m/s)", distance_km, one_way);
            println!("round-trip floor = {:.1} µs", roundtrip);
        }
        _ => unreachable!(),
    }
}
