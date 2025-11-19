import feedparser
import requests
import re


def extract_cve_ids(url: str):
    try:
        response = requests.get(f"{url}/json/", timeout=10)
        response.raise_for_status()
        data = response.json()
        cve_ids = [cve["name"] for cve in data.get("cves", [])]
        return cve_ids
    except Exception as e:
        # print(f"Erreur lors de l'extraction des CVE-ID: {e}")
        return []


def get_details_cvss(cve_id: str):
    try:
        # Nettoyer le CVE-ID (enlever les espaces, crochets, etc.)
        cve_id = str(cve_id).strip().strip("[]'\"")
        
        url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
        # print(f"Récupération: {url}")
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        data = response.json()
        
        # Vérifier que la réponse contient les données attendues
        if "error" in data:
            # print(f"Erreur API: {data.get('message', 'Erreur inconnue')}")
            return None
        
        if "containers" not in data:
            # print(f"Pas de données pour {cve_id}")
            return None
        
        cna = data.get("containers", {}).get("cna", {})
        
        # Extraire la description
        description = cna.get("descriptions", [{}])[0].get("value", "Non disponible")
        
        # Extraire le score CVSS (gérer les différentes versions)
        cvss_score = "Non disponible"
        base_severity = "Non disponible"
        
        metrics = cna.get("metrics", [])
        if metrics:
            cvss_v3_1 = metrics[0].get("cvssV3_1")
            cvss_v3_0 = metrics[0].get("cvssV3_0")
            cvss_v2 = metrics[0].get("cvssV2")
            
            if cvss_v3_1:
                cvss_score = cvss_v3_1.get("baseScore", "Non disponible")
                base_severity = cvss_v3_1.get("baseSeverity", "Non disponible")
            elif cvss_v3_0:
                cvss_score = cvss_v3_0.get("baseScore", "Non disponible")
                base_severity = cvss_v3_0.get("baseSeverity", "Non disponible")
            elif cvss_v2:
                cvss_score = cvss_v2.get("baseScore", "Non disponible")
        
        # Extraire CWE
        cwe = "Non disponible"
        cwe_desc = "Non disponible"
        problemtype = cna.get("problemTypes", [])
        
        if problemtype and len(problemtype) > 0:
            descriptions = problemtype[0].get("descriptions", [])
            if descriptions:
                cwe = descriptions[0].get("cweId", "Non disponible")
                cwe_desc = descriptions[0].get("description", "Non disponible")
        
        # Extraire les produits affectés
        affected = cna.get("affected", [])
        
        vendor = "Non disponible"
        product_name = "Non disponible"
        versions = []
        
        if affected:
            for product in affected:
                vendor = product.get("vendor", "Non disponible")
                product_name = product.get("product", "Non disponible")
                product_versions = product.get("versions", [])
                versions = [v.get("version") for v in product_versions if v.get("status") == "affected"]
                break  # Prendre le premier produit

        return {
            "cve_id": cve_id,
            "vendor": vendor,
            "product": product_name,
            "affected_versions": ', '.join(versions) if versions else "Non disponible",
            "description": description,
            "cvss_score": cvss_score,
            "base_severity": base_severity,
            "cwe_id": cwe,
            "cwe_desc": cwe_desc,
        }
    
    except Exception as e:
        # print(f"Erreur CVSS pour {cve_id}: {e}")
        return None


def get_details_epss(cve_id: str):
    try:
        # Nettoyer le CVE-ID
        cve_id = str(cve_id).strip().strip("[]'\"")
        
        url = f"https://api.first.org/data/v1/epss?cve={cve_id}"
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        data = response.json()
        
        epss_data = data.get("data", [])
        if epss_data:
            epss_score = epss_data[0].get("epss", "Non disponible")
        else:
            epss_score = "Non disponible"

        return {
            "cve_id": cve_id,
            "epss_score": epss_score,
        }
    
    except Exception as e:
        # print(f"Erreur EPSS pour {cve_id}: {e}")
        return {
            "cve_id": cve_id,
            "epss_score": "Non disponible",
        }


def merge_cve_data(cve_id: str):
    """Fusionne les données CVSS et EPSS pour un CVE-ID."""
    cvss_data = get_details_cvss(cve_id)
    
    if cvss_data is None:
        return None
    
    epss_data = get_details_epss(cve_id)
    merged_data = {**cvss_data, **epss_data}
    return merged_data


def fetch_rss_feed(url):
    return feedparser.parse(url)


def main():
    url = "https://cert.ssi.gouv.fr/avis/feed/"
    rss_feed = fetch_rss_feed(url)

    all_cve_data = []

    for entry in rss_feed.entries[0:1]:
        # print(f"\n{'='*60}")
        # print(f"Bulletin: {entry.title}")
        # print(f"{'='*60}\n")
        
        # Extraire les CVE-ID pour ce bulletin
        cve_ids = extract_cve_ids(entry.link)
        # print(f"CVE-ID trouvés: {cve_ids}\n")
        
        # Pour chaque CVE-ID, fusionner les données
        for cve_id in cve_ids:
            cve_data = merge_cve_data(cve_id)
            
            if cve_data is not None:
                all_cve_data.append(cve_data)
                # print(f"\nCVE-ID: {cve_data['cve_id']}")
                # print(f"  Détails CVSS: {cve_data['cvss_score']}")
                # print(f"  Gravité: {cve_data['base_severity']}")
                # print(f"  Détails EPSS: {cve_data['epss_score']}")
                # print(f"  Description: {cve_data['description'][:80]}...")
                # print(f"  Produits affectés: {cve_data['product']}")
                # print(f"  Versions affectées: {cve_data['affected_versions']}")
                # print(f"  CWE ID: {cve_data['cwe_id']}")
                # print(f"  CWE Description: {cve_data['cwe_desc'][:60]}...")
                # print("-" * 60)
    
    # Afficher le résumé final
    # print(f"\n\n{'='*60}")
    # print(f"RÉSUMÉ: {len(all_cve_data)} CVE(s) traité(e)s avec succès")
    # print(f"{'='*60}\n")
    
    return all_cve_data


# UTILISATION
if __name__ == "__main__":
    result = main()