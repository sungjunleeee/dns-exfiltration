from scapy.all import rdpcap, hexdump
import sys

def inspect_packet(pcap_file, frame_number):
    """
    Inspects a specific packet in a PCAP file.
    """
    print(f"[*] Inspecting packet {frame_number} in {pcap_file}...")
    try:
        packets = rdpcap(pcap_file)
    except Exception as e:
        print(f"Error reading file: {e}")
        return

    if frame_number <= 0 or frame_number > len(packets):
        print(f"Error: Frame number {frame_number} is out of bounds.")
        return

    packet = packets[frame_number - 1]
    print("\n--- Packet Summary ---")
    print(packet.summary())

    print("\n--- Packet Details ---")
    packet.show()

    print("\n--- Full Packet Hexdump ---")
    hexdump(packet)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python3 inspect_packet.py <pcap_file> <frame_number>")
        sys.exit(1)

    pcap_file = sys.argv[1]
    try:
        frame_number = int(sys.argv[2])
    except ValueError:
        print("Error: Frame number must be an integer.")
        sys.exit(1)

    inspect_packet(pcap_file, frame_number)
