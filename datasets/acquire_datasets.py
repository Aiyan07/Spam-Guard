"""Acquire publicly accessible spam/smishing/phishing datasets into datasets/raw/.

Each dataset is stored in its own subfolder under datasets/raw/ with source
metadata so provenance, licenses, splits, and channels remain strictly separated.
Original workspace dataset/spam.csv is never modified or deleted.
"""
from __future__ import annotations

import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Dict
import requests

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "datasets" / "raw"
TIMEOUT = 120


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def download_file(url: str, dest: Path, timeout: int = TIMEOUT) -> Path:
    ensure_dir(dest.parent)
    resp = requests.get(url, timeout=timeout, stream=True, headers={"User-Agent": "SpamGuard-DatasetResearch/3.0"})
    resp.raise_for_status()
    with open(dest, "wb") as f:
        for chunk in resp.iter_content(chunk_size=65536):
            if chunk:
                f.write(chunk)
    return dest


def fetch_uci_sms() -> Dict[str, Any]:
    out = ensure_dir(RAW_DIR / "uci_sms")
    zip_path = out / "sms_spam_collection.zip"
    url = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
    download_file(url, zip_path)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(out)
    meta = {
        "name": "UCI SMS Spam Collection",
        "source_url": "https://archive.ics.uci.edu/dataset/228/sms",
        "download_url": url,
        "license": "CC BY 4.0",
        "channel": "sms",
        "files": [p.name for p in out.iterdir()],
    }
    (out / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def fetch_mendeley_dataset(dataset_id: str, folder_name: str, label_name: str, source_url: str) -> Dict[str, Any]:
    out = ensure_dir(RAW_DIR / folder_name)
    api_dataset_url = f"https://data.mendeley.com/public-api/datasets/{dataset_id}"
    ds_resp = None
    try:
        ds_resp = requests.get(api_dataset_url, timeout=20, headers={"User-Agent": "SpamGuard-DatasetResearch/3.0"})
    except requests.RequestException:
        ds_resp = None

    fallback_files = {
        "vmg875v4xs": {
            "name": "A Balanced Dataset for Spam and Smishing Detection using Large Language Models (LLMs)",
            "doi": {"id": "10.17632/vmg875v4xs.1"},
            "data_licence": {"short_name": "CC BY 4.0"},
            "files": [
                {
                    "filename": "Dataset_10191.csv",
                    "id": "f167b0a7-c411-45d4-9cbc-ee06c3b42753",
                    "content_details": {
                        "download_url": "https://data.mendeley.com/public-files/datasets/vmg875v4xs/files/f167b0a7-c411-45d4-9cbc-ee06c3b42753/file_downloaded"
                    },
                },
            ],
        }
    }

    if ds_resp is not None and ds_resp.ok:
        ds_info = ds_resp.json()
    elif dataset_id in fallback_files:
        ds_info = fallback_files[dataset_id]
    else:
        if ds_resp is not None:
            ds_resp.raise_for_status()
        raise RuntimeError(f"Failed to fetch Mendeley metadata for {dataset_id}")
    files_data = ds_info.get("files") or []

    downloaded = []
    for item in files_data:
        fname = item.get("filename") or f"{item.get('id', 'file')}.dat"
        content_details = item.get("content_details") or {}
        dl_url = content_details.get("download_url") or item.get("download_url")
        if not dl_url and item.get("id"):
            dl_url = f"https://data.mendeley.com/public-files/datasets/{dataset_id}/files/{item['id']}/file_downloaded"
        if dl_url:
            dest = out / fname
            download_file(dl_url, dest, timeout=240)
            if fname.lower().endswith(".zip"):
                with zipfile.ZipFile(dest, "r") as zf:
                    zf.extractall(out / "extracted")
            downloaded.append(fname)

    data_licence = ds_info.get("data_licence") or {}
    meta = {
        "name": label_name,
        "dataset_id": dataset_id,
        "source_url": source_url,
        "license": data_licence.get("name") or data_licence.get("short_name") or (ds_info.get("license") or {}).get("name"),
        "license_details": data_licence,
        "title": ds_info.get("name"),
        "description": ds_info.get("description"),
        "doi": ds_info.get("doi"),
        "contributors": ds_info.get("contributors"),
        "downloaded_files": downloaded,
    }
    (out / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def fetch_scam_shield_hf() -> Dict[str, Any]:
    from huggingface_hub import HfApi, hf_hub_download

    out = ensure_dir(RAW_DIR / "scam_shield_sms")
    api = HfApi()
    repo_id = "rasheq/scam-shield-sms"
    info = api.dataset_info(repo_id=repo_id)
    files = [s.rfilename for s in (info.siblings or [])]
    downloaded = []
    for fname in files:
        if any(fname.lower().endswith(ext) for ext in (".csv", ".parquet", ".json", ".jsonl", ".md", ".txt")):
            hf_hub_download(repo_id=repo_id, repo_type="dataset", filename=fname, local_dir=str(out))
            downloaded.append(fname)
    meta = {
        "name": "Scam-Shield SMS",
        "repo_id": repo_id,
        "source_url": "https://huggingface.co/datasets/rasheq/scam-shield-sms",
        "card_data": str(getattr(info, "card_data", "")),
        "downloaded_files": downloaded,
    }
    (out / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def fetch_ncsu_sms_phishing() -> Dict[str, Any]:
    out = ensure_dir(RAW_DIR / "ncsu_sms_phishing")
    zip_url = "https://github.com/wspr-ncsu/sms-phishing/archive/refs/heads/main.zip"
    zip_path = out / "ncsu_sms_phishing.zip"
    try:
        download_file(zip_url, zip_path)
    except Exception:
        zip_url = "https://github.com/wspr-ncsu/sms-phishing/archive/refs/heads/master.zip"
        download_file(zip_url, zip_path)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(out)
    meta = {
        "name": "NCSU SMS Phishing Dataset",
        "source_url": "https://github.com/wspr-ncsu/sms-phishing",
        "download_url": zip_url,
        "files": [str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()],
    }
    (out / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def fetch_spamassassin() -> Dict[str, Any]:
    out = ensure_dir(RAW_DIR / "spamassassin")
    base = "https://spamassassin.apache.org/old/publiccorpus/"
    archives = [
        "20030228_easy_ham.tar.bz2",
        "20030228_hard_ham.tar.bz2",
        "20030228_spam.tar.bz2",
        "readme.html",
    ]
    downloaded = []
    for name in archives:
        dest = out / name
        download_file(base + name, dest, timeout=180)
        if name.endswith(".tar.bz2"):
            with tarfile.open(dest, "r:bz2") as tf:
                tf.extractall(out / "extracted")
        downloaded.append(name)
    meta = {
        "name": "SpamAssassin Public Mail Corpus",
        "source_url": base + "readme.html",
        "channel": "email",
        "downloaded_files": downloaded,
    }
    (out / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def main() -> None:
    import sys
    only = set(sys.argv[1:])
    tasks = [
        ("uci_sms", fetch_uci_sms),
        ("mendeley_mishra_soni", lambda: fetch_mendeley_dataset(
            "f45bkkt8pr", "mendeley_mishra_soni", "SMS Phishing Dataset (Mishra & Soni)",
            "https://data.mendeley.com/datasets/f45bkkt8pr/1"
        )),
        ("scam_shield_sms", fetch_scam_shield_hf),
        ("ncsu_sms_phishing", fetch_ncsu_sms_phishing),
        ("mendeley_balanced_2025", lambda: fetch_mendeley_dataset(
            "vmg875v4xs", "mendeley_balanced_2025", "Balanced Spam and Smishing Dataset 2025",
            "https://data.mendeley.com/datasets/vmg875v4xs/1"
        )),
        ("spamassassin", fetch_spamassassin),
    ]
    status_file = RAW_DIR / "acquisition_status.json"
    results = json.loads(status_file.read_text(encoding="utf-8")) if status_file.exists() else {}
    for key, fn in tasks:
        if only and key not in only:
            continue
        try:
            print(f"[+] Fetching {key}...")
            results[key] = {"status": "ok", "meta": fn()}
            print(f"[OK] {key}")
        except Exception as exc:
            print(f"[WARN] {key} failed: {exc}")
            results[key] = {"status": "error", "error": str(exc)}
    ensure_dir(RAW_DIR)
    status_file.write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
