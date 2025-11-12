
import os
import glob
import csv
import re
import math
import argparse
from collections import defaultdict

def calculate_entropy(s):
    """Calculates the Shannon entropy of a string."""
    if not s:
        return 0
    entropy = 0
    for char_code in range(256):
        p_x = float(s.count(chr(char_code))) / len(s)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def analyze_csv(file_path, entropy_threshold=4.0):
    """Analyzes a single DNS query CSV file for exfiltration indicators."""
    filename = os.path.basename(file_path)
    print(f"--- Analyzing file: {filename} ---")

    results = {
        "high_entropy_queries": [],
        "suspicious_query_types": defaultdict(int),
        "max_query_length": 0,
        "longest_query_name": "",
        "query_count": 0,
    }

    try:
        with open(file_path, 'r', newline='', encoding='utf-8') as csvfile:
            reader = csv.reader(csvfile, delimiter='\t')
            header = next(reader, None)
            if not header or 'dns_qry_name' not in header:
                print(f"  Warning: Missing 'dns_qry_name' in header of {filename}")
                return

            # Map header names to indices for robustness
            header_map = {col: i for i, col in enumerate(header)}
            qname_idx = header_map.get('dns_qry_name')
            qtype_idx = header_map.get('dns_qry_type')

            for row in reader:
                if len(row) <= qname_idx:
                    continue
                
                results["query_count"] += 1
                query_name = row[qname_idx]
                
                # 1. Check for high entropy in the query name's first subdomain
                first_subdomain = query_name.split('.')[0]
                entropy = calculate_entropy(first_subdomain)
                if entropy > entropy_threshold:
                    results["high_entropy_queries"].append((query_name, entropy))

                # 2. Track query types, looking for unusual ones
                if qtype_idx and len(row) > qtype_idx:
                    query_type = row[qtype_idx]
                    # TXT, NULL, CNAME can be used for exfil
                    if query_type in ['16', '10', '5']: # TXT, NULL, CNAME
                         results["suspicious_query_types"][query_type] += 1

                # 3. Check for unusually long query names
                length = len(query_name)
                if length > results["max_query_length"]:
                    results["max_query_length"] = length
                    results["longest_query_name"] = query_name

    except (IOError, UnicodeDecodeError) as e:
        print(f"  Error reading file {filename}: {e}")
        return

    # Print results for the file
    print(f"  Total queries found: {results['query_count']}")
    
    print(f"  Longest query found: '{results['longest_query_name']}' ({results['max_query_length']} chars)")

    print(f"  Suspicious query types (TXT, NULL, CNAME):")
    if results["suspicious_query_types"]:
        for q_type, count in results["suspicious_query_types"].items():
            print(f"    Type {q_type}: {count} queries")
    else:
        print("    None found.")

    print(f"  High-entropy queries (subdomain entropy > {entropy_threshold}):")
    if results["high_entropy_queries"]:
        # Sort by entropy descending, show top 5
        top_5 = sorted(results["high_entropy_queries"], key=lambda x: x[1], reverse=True)[:5]
        for name, entropy in top_5:
            print(f"    Entropy={entropy:.2f}: {name}")
    else:
        print("    None found.")
    
    print("")

def main():
    """Main function to find and process CSV files."""
    parser = argparse.ArgumentParser(description="Advanced analysis of DNS CSV files for exfiltration detection.")
    parser.add_argument("path", help="Path to a single CSV file or a directory containing CSV files.")
    parser.add_argument("--entropy", type=float, default=4.0, help="Entropy threshold for subdomain analysis (default: 4.0).")
    
    args = parser.parse_args()

    if os.path.isdir(args.path):
        csv_files = glob.glob(os.path.join(args.path, '*.csv'))
        csv_files.sort()
    elif os.path.isfile(args.path):
        csv_files = [args.path]
    else:
        print(f"Error: Path '{args.path}' is not a valid file or directory.")
        return

    if not csv_files:
        print(f"No CSV files found in '{args.path}'.")
        return

    for file_path in csv_files:
        analyze_csv(file_path, args.entropy)

if __name__ == "__main__":
    main()
