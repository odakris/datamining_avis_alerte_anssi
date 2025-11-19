import json
import os
import pandas as pd
from pathlib import Path
from datetime import datetime

# ================================
#  CONFIG
# ================================
BASE_DIR = Path(os.path.dirname(__file__)) / "datamining_data"
ALERTS_DIR = BASE_DIR / "alertes"
AVIS_DIR = BASE_DIR / "avis"
MITRE_DIR = BASE_DIR / "mitre"
FIRST_DIR = BASE_DIR / "first"


# ================================
#  Utility
# ================================
def read_json_file(path: Path):
    """Read and parse a JSON file."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        print(f"Error reading {path}: {e}")
        return None


# ================================
#  Extract CVE IDs from ANSSI JSON
# ================================
def extract_cve_ids(anssi_json):
    """Extract all CVE IDs from ANSSI JSON data."""
    if not anssi_json:
        return []
    return [c["name"] for c in anssi_json.get("cves", []) if "name" in c]


# ================================
#  MITRE Data
# ================================
def get_cve_details(cve_id: str):
    """Fetch CVSS score, severity, and CWE from MITRE data."""
    path = MITRE_DIR / cve_id
    if not path.exists():
        return None

    data = read_json_file(path)
    if not data:
        return None

    cna = data.get("containers", {}).get("cna", {})

    # Extract CVSS score and severity
    cvss_score = None
    base_severity = None
    metrics = cna.get("metrics", [])
    if metrics:
        metric_data = metrics[0]
        for key, value in metric_data.items():
            if key.startswith("cvss"):
                cvss_score = value.get("baseScore", None)
                base_severity = value.get("baseSeverity", None)

    # Extract CWE (Common Weakness Enumeration)
    cwe_id = None
    pt = cna.get("problemTypes", [])
    if pt and pt[0].get("descriptions"):
        d = pt[0]["descriptions"][0]
        cwe_id = d.get("cweId", None)

    # Extract affected product info
    vendor = None
    product = None
    versions = []
    affected = cna.get("affected", [])
    if affected:
        a = affected[0]
        vendor = a.get("vendor", None)
        product = a.get("product", None)
        versions = [v.get("version") for v in a.get("versions", []) if v.get("version")]

    return {
        "cvss_score": cvss_score,
        "base_severity": base_severity,
        "cwe_id": cwe_id,
        "vendor": vendor,
        "product": product,
        "affected_versions": ", ".join(versions) if versions else None,
    }


# ================================
#  FIRST (EPSS)
# ================================
def get_epss(cve_id: str):
    """Fetch EPSS (Exploit Prediction Scoring System) data from FIRST."""
    path = FIRST_DIR / cve_id
    if not path.exists():
        return None

    data = read_json_file(path)
    if data and "data" in data and data["data"]:
        return data["data"][0].get("epss", None)

    return None


# ================================
#  Merge MITRE + EPSS
# ================================
def merge_cve_data(cve_id: str):
    """Combine MITRE and FIRST data for a single CVE."""
    cve_details = get_cve_details(cve_id)
    if not cve_details:
        return None
    
    epss_score = get_epss(cve_id)
    
    return {
        **cve_details,
        "cve_id": cve_id,
        "epss_score": epss_score,
    }


# ================================
#  ANSSI Metadata
# ================================
def extract_anssi_metadata(anssi_json, bulletin_type, file_name):
    """Extract ANSSI bulletin metadata."""
    bulletin_id = anssi_json.get("reference", file_name.stem)
    title = anssi_json.get("title", None)

    # Get publication date (first revision)
    revisions = anssi_json.get("revisions", [])
    pub_date = None
    if revisions:
        try:
            pub_date = datetime.fromisoformat(revisions[0]["revision_date"]).isoformat()
        except Exception:
            pass

    url = f"https://www.cert.ssi.gouv.fr/{bulletin_type}/{bulletin_id}/"

    return {
        "anssi_bulletin_id": bulletin_id,
        "anssi_bulletin_title": title,
        "anssi_bulletin_type": bulletin_type,
        "publication_date": pub_date,
        "anssi_bulletin_url": url,
    }


# ================================
#  Process Folder
# ================================
def process_folder(folder: Path, bulletin_type: str):
    """Process all files in a folder and extract CVE data."""
    rows = []
    file_count = 0

    for file in folder.glob("*"):
        anssi_json = read_json_file(file)
        if not anssi_json:
            continue

        file_count += 1
        meta = extract_anssi_metadata(anssi_json, bulletin_type, file)
        cve_ids = extract_cve_ids(anssi_json)

        print(f"  Processing {file.name}: {len(cve_ids)} CVEs found")

        for cve in cve_ids:
            cve_data = merge_cve_data(cve)
            if cve_data:
                rows.append({**meta, **cve_data})

    print(f"  {bulletin_type.upper()}: {file_count} files processed, {len(rows)} total rows\n")
    return rows


# ================================
#  MAIN
# ================================
def main():
    print("=" * 50)
    print("ANSSI CVE Dataset Generator")
    print("=" * 50 + "\n")

    all_rows = []

    # Process alerts
    print("Processing ALERTS...")
    all_rows += process_folder(ALERTS_DIR, "alerte")

    # Process advisories
    print("Processing AVIS...")
    all_rows += process_folder(AVIS_DIR, "avis")

    # Create DataFrame and save
    print("Creating dataset...")
    df = pd.DataFrame(all_rows)

    # Reorder columns for clarity
    column_order = [
        "anssi_bulletin_id",
        "anssi_bulletin_title",
        "anssi_bulletin_type",
        "publication_date",
        "anssi_bulletin_url",
        "cve_id",
        "cvss_score",
        "base_severity",
        "cwe_id",
        "epss_score",
        "vendor",
        "product",
        "affected_versions",
    ]
    df = df[column_order]

    print(f"Saving CSV file...")
    df.to_csv("anssi_cve_dataset.csv", index=False, encoding="utf-8-sig")

    print("\n" + "=" * 50)
    print(f" Complete! CSV saved: anssi_cve_dataset.csv")
    print(f"  Total rows: {len(df)}")
    print(f"  Columns: {', '.join(df.columns.tolist())}")
    print("=" * 50)


if __name__ == "__main__":
    main()