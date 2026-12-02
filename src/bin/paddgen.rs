use rand::RngCore;
use tcp_udp::entropy::EntropySource;
use tcp_udp::pad::Direction;
use tcp_udp::padfile;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!(
            "usage: paddgen <output_path> <size_bytes> <direction 0=AtoB 1=BtoA> <epoch> [pad_id_hex]"
        );
        eprintln!(
            "epoch is the bundle generation this pad belongs to; the bundle \
             verifier refuses pads badged for any other epoch."
        );
        std::process::exit(2);
    }
    let path = &args[1];
    let size: usize = args[2].parse().expect("size_bytes must be an integer");
    let direction = match args[3].as_str() {
        "0" => Direction::AtoB,
        "1" => Direction::BtoA,
        _ => {
            eprintln!("direction must be 0 (AtoB) or 1 (BtoA)");
            std::process::exit(2);
        }
    };
    let epoch: u64 = args[4].parse().expect("epoch must be an integer");
    let id: [u8; 16] = if args.len() >= 6 {
        let bytes = hex::decode(&args[5]).expect("pad_id must be 32 hex chars");
        bytes.try_into().expect("pad_id must be 16 bytes")
    } else {
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        id
    };

    let mut rng = EntropySource::new().expect("entropy source");
    let (_pad, file_bytes, commitment) = padfile::create(id, direction, size, epoch, &mut rng);

    padfile::write_sync(std::path::Path::new(path), &file_bytes).expect("write pad file");

    println!("pad_id:     {}", hex::encode(id));
    println!("direction:  {:?}", direction);
    println!("size:       {}", size);
    println!("epoch:      {}", epoch);
    println!("commitment: {}", hex::encode(commitment));
    println!("written:    {}", path);
}
