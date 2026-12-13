# Library and format tests (no CLI dependencies)
test:
    cargo test

# Everything, including the command-line suite (drives the crypt4gh binary)
test-all:
    cargo test --features bin -- --test-threads 1

deny:
    cargo deny check
