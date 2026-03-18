import re
import requests
import openpyxl
from io import BytesIO
from concurrent.futures import ThreadPoolExecutor
from google.oauth2.service_account import Credentials
from googleapiclient.discovery import build

# ================= CONFIG =================
MASTER_SHEET_ID = "1HKt43LNdg58wWysEKIkbxZMY9YgPfq9urJTQlJFDKjU"
KEYWORD = "Phạm Cao Thảo Nguyên".lower()
SERVICE_FILE = "tool-scan-148889daf504.json"
MAX_WORKERS = 10
# ==========================================


# ===== AUTH =====
SCOPES = ["https://www.googleapis.com/auth/spreadsheets.readonly"]

creds = Credentials.from_service_account_file(
    SERVICE_FILE, scopes=SCOPES
)

service = build("sheets", "v4", credentials=creds)


# ===== LẤY RICH TEXT LINK =====
def get_links_from_master():
    print("Đang đọc master sheet bằng API...")

    result = service.spreadsheets().get(
        spreadsheetId=MASTER_SHEET_ID,
        includeGridData=True
    ).execute()

    links = []

    for sheet in result.get("sheets", []):
        for data in sheet.get("data", []):
            for row in data.get("rowData", []):
                for cell in row.get("values", []):
                    runs = cell.get("textFormatRuns")
                    if runs:
                        for run in runs:
                            link = run.get("format", {}).get("link")
                            if link and "uri" in link:
                                links.append(link["uri"])

    links = list(set(links))
    print("Tổng link tìm được:", len(links))
    return links


# ===== SCAN GOOGLE SHEET =====
def scan_sheet(url):
    m = re.search(r"/d/([a-zA-Z0-9-_]+)", url)
    if not m:
        return None

    sid = m.group(1)

    try:
        xlsx_url = f"https://docs.google.com/spreadsheets/d/{sid}/export?format=xlsx"
        r = requests.get(xlsx_url, timeout=15)

        if "application" not in r.headers.get("Content-Type", ""):
            return None

        wb = openpyxl.load_workbook(BytesIO(r.content), data_only=True)

        for sheet in wb.worksheets:
            for row in sheet.iter_rows(values_only=True):
                for cell in row:
                    if cell and KEYWORD in str(cell).lower():
                        return url

    except Exception as e:
        print("Sheet error:", url, e)

    return None


# ===== SCAN GOOGLE DOC =====
def scan_doc(url):
    m = re.search(r"/d/([a-zA-Z0-9-_]+)", url)
    if not m:
        return None

    did = m.group(1)

    try:
        txt_url = f"https://docs.google.com/document/d/{did}/export?format=txt"
        r = requests.get(txt_url, timeout=15)

        if KEYWORD in r.text.lower():
            return url

    except Exception as e:
        print("Doc error:", url, e)

    return None


# ===== SCAN DRIVE FILE =====
def scan_drive_file(url):
    m = re.search(r"/d/([a-zA-Z0-9-_]+)", url)
    if not m:
        return None

    fid = m.group(1)

    try:
        download_url = f"https://drive.google.com/uc?export=download&id={fid}"
        r = requests.get(download_url, timeout=15)

        content_type = r.headers.get("Content-Type", "")

        if "application/vnd.openxmlformats" in content_type:
            wb = openpyxl.load_workbook(BytesIO(r.content), data_only=True)
            for sheet in wb.worksheets:
                for row in sheet.iter_rows(values_only=True):
                    for cell in row:
                        if cell and KEYWORD in str(cell).lower():
                            return url

        elif "text" in content_type:
            if KEYWORD in r.text.lower():
                return url

    except Exception as e:
        print("Drive error:", url, e)

    return None


# ===== SCAN WEB LINK =====
def scan_web(url):
    try:
        r = requests.get(url, timeout=10)
        if KEYWORD in r.text.lower():
            return url
    except:
        return None
    return None


# ===== AUTO DETECT =====
def scan_one(url):
    print("Đang xử lý:", url)

    if "spreadsheets" in url:
        return scan_sheet(url)

    elif "document" in url:
        return scan_doc(url)

    elif "drive.google.com/file" in url:
        return scan_drive_file(url)

    else:
        return scan_web(url)


# ===== MAIN =====
def main():
    links = get_links_from_master()

    found = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        results = executor.map(scan_one, links)

        for r in results:
            if r:
                found.append(r)

    print("\n=== FILE CHỨA TỪ KHÓA ===")
    for f in found:
        print(f)

    print("\nTìm thấy:", len(found))


if __name__ == "__main__":
    main()