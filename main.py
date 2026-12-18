
import hashlib
import json
import argparse
from pathlib import Path
from datetime import datetime

# Project folders
BASE_DIR = Path(__file__).resolve().parent
MONITOR_DIR = BASE_DIR / "monitored_files"
REPORT_DIR = BASE_DIR / "reports"
BASELINE_FILE = BASE_DIR / "baseline.json"


# Calculate SHA-256 hash of a file
def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            data = file.read(4096)

            if not data:
                break

            sha256.update(data)

    return sha256.hexdigest()


# Scan all files in monitored_files
def scan_files():
    file_data = {}

    for file_path in MONITOR_DIR.rglob("*"):
        if file_path.is_symlink():
            continue

        if file_path.is_file():
            relative_path = str(file_path.relative_to(MONITOR_DIR))
            file_hash = calculate_hash(file_path)

            file_data[relative_path] = {
                "sha256": file_hash,
                "size": file_path.stat().st_size
            }

    return file_data


# Create trusted baseline
def create_baseline():
    files = scan_files()

    baseline = {
        "algorithm": "SHA-256",
        "created_at": datetime.now().isoformat(),
        "files": files
    }

    temporary_file = BASELINE_FILE.with_suffix(".tmp")

    with open(temporary_file, "w", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4)

    temporary_file.replace(BASELINE_FILE)

    print("\nBASELINE CREATED SUCCESSFULLY!")
    print("Files recorded:", len(files))


# Check file integrity
def check_integrity():
    if not BASELINE_FILE.exists():
        print("ERROR: Baseline not found. Run baseline first.")
        return

    with open(BASELINE_FILE, "r", encoding="utf-8") as file:
        baseline = json.load(file)

    if baseline.get("algorithm") != "SHA-256":
        print("ERROR: Unsupported baseline algorithm.")
        return

    old_files = baseline.get("files", {})
    if not isinstance(old_files, dict):
        print("ERROR: Invalid baseline format.")
        return

    current_files = scan_files()

    old_names = set(old_files)
    current_names = set(current_files)

    added = current_names - old_names
    deleted = old_names - current_names

    modified = []

    for name in old_names & current_names:
        if old_files[name].get("sha256") != current_files[name]["sha256"]:
            modified.append(name)

    # Display results
    print("\nFILE INTEGRITY SCAN")
    print("===================")

    print("\nMODIFIED FILES:")
    print("\n".join(modified) if modified else "None")

    print("\nDELETED FILES:")
    print("\n".join(deleted) if deleted else "None")

    print("\nNEW FILES:")
    print("\n".join(added) if added else "None")

    if added or deleted or modified:
        status = "WARNING: FILE CHANGES DETECTED"
    else:
        status = "CLEAN"

    print("\nSECURITY STATUS:", status)

    # Save scan report
    REPORT_DIR.mkdir(exist_ok=True)

    report = {
        "scan_time": datetime.now().isoformat(),
        "status": status,
        "modified_files": modified,
        "deleted_files": list(deleted),
        "new_files": list(added)
    }

    report_name = datetime.now().strftime("report_%Y%m%d_%H%M%S_%f.json")
    report_path = REPORT_DIR / report_name

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("REPORT SAVED:", report_path)


# Main program
def main():
    MONITOR_DIR.mkdir(exist_ok=True)
    REPORT_DIR.mkdir(exist_ok=True)

    parser = argparse.ArgumentParser(
        description="SHA-256 File Integrity Monitor"
    )

    parser.add_argument(
        "command",
        choices=["baseline", "check"],
        help="Choose baseline or check"
    )

    args = parser.parse_args()

    try:
        if args.command == "baseline":
            create_baseline()
        elif args.command == "check":
            check_integrity()

    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("ERROR:", error)


if __name__ == "__main__":
    main()
