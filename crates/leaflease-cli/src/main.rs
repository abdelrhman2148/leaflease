fn main() {
    let code = leaflease_cli::main_from(std::env::args());
    std::process::exit(code);
}
