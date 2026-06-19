{ pkgs ? import <nixpkgs> {} }:

pkgs.mkShell {
  buildInputs = [
    (pkgs.python3.withPackages (ps: with ps; [
      scapy
      numpy
      rich
    ]))
  ];

  shellHook = ''
    echo "=================================================="
    echo " Welcome to the NetSentry Development Environment "
    echo "=================================================="
    echo "Dependencies loaded:"
    echo "  - Python 3"
    echo "  - Scapy"
    echo "  - NumPy"
    echo "  - Rich"
    echo ""
    echo "To run tests: python3 scratch/test_detection.py"
    echo "To run NetSentry: sudo python3 netsentry_cli.py -i <interface>"
    echo "=================================================="
  '';
}
