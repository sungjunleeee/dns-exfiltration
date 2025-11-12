import pandas as pd
from scapy.all import rdpcap, DNS, DNSQR
import os
import glob


def analyze_dns_labels(qname_raw, frame_number):
    """
    Analyzes the labels of a DNS query name for non-standard label types.
    """
    i = 0
    while i < len(qname_raw) and qname_raw[i] != 0:
        label_byte = qname_raw[i]
        label_type = (label_byte >> 6) & 0x03  # Extract top 2 bits
        actual_len = label_byte & 0x3F  # Extract lower 6 bits

        # Check for extended labels (type 01) or reserved (type 10)
        if label_type == 1:  # Extended label (01 binary)
            print(f"[!] Extended label type (01) found in packet {frame_number}")
            print(f"    Raw bytes: {qname_raw[i:min(i+10, len(qname_raw))].hex()}")
            return
        elif label_type == 2:  # Reserved type (10 binary)
            print(f"[!] Reserved label type (10) found in packet {frame_number}")
            print(f"    Raw bytes: {qname_raw[i:min(i+10, len(qname_raw))].hex()}")
            return
        elif label_type == 3:  # Compression pointer (11 binary)
            # Compression pointer uses 14 bits total (6 bits + next byte)
            if i + 1 < len(qname_raw):
                pointer_offset = ((label_byte & 0x3F) << 8) | qname_raw[i + 1]
                # Compression pointer ends the name sequence
                break
            else:
                print(f"[!] Incomplete compression pointer in packet {frame_number}")
                return
        else:  # Standard label (type 00)
            # Move to next label: skip length byte + label data
            if actual_len == 0:
                break
            i += actual_len + 1

            # Safety check to prevent infinite loops
            if i > len(qname_raw):
                print(f"[!] Label parsing exceeded buffer in packet {frame_number}")
                return


def analyze_pcap(pcap_file, csv_file):
    """
    Analyzes a PCAP file for potential DNS exfiltration and other anomalies.
    """
    print(f"[*] Analyzing {pcap_file}...")
    try:
        packets = rdpcap(pcap_file)
        csv_data = pd.read_csv(csv_file, sep="\t")
    except Exception as e:
        print(f"Error reading files: {e}")
        return

    # Assuming packets and csv rows are in order
    for i, packet in enumerate(packets):
        if i < len(csv_data):
            csv_row = csv_data.iloc[i]
            if packet.haslayer(DNSQR):
                # Analyze DNS labels for extended label types
                try:
                    analyze_dns_labels(packet[DNSQR].qname, csv_row["frame_number"])
                except Exception as e:
                    print(f"Error analyzing packet {csv_row['frame_number']}: {e}")


if __name__ == "__main__":
    captures_dir = "/Users/sungjun/programming/dns-exfiltration/captures"

    pcap_files = glob.glob(f"{captures_dir}/*.pcap")
    if not pcap_files:
        print("No pcap files found.")
        exit()

    for pcap_file in pcap_files:
        csv_file = pcap_file.replace("-anonymized-key1.pcap", "-extrafields.csv")

        if os.path.exists(csv_file):
            analyze_pcap(pcap_file, csv_file)
        else:
            print(f"Warning: CSV file not found for {pcap_file}")

    print("Analysis complete.")
