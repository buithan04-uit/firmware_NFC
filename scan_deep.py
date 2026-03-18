import re
import sys
import requests
import openpyxl
import time
import warnings
import logging
from io import BytesIO
from concurrent.futures import ThreadPoolExecutor
from google.oauth2.service_account import Credentials
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

# Suppress warnings
warnings.filterwarnings('ignore', category=UserWarning, module='openpyxl')
logging.getLogger('googleapiclient.http').setLevel(logging.ERROR)

# ================= CONFIG =================
MASTER_SHEET_ID = "1HKt43LNdg58wWysEKIkbxZMY9YgPfq9urJTQlJFDKjU"

# TÌM KIẾM LINH HOẠT - nhiều biến thể
KEYWORDS = [
    "phạm cao thảo nguyên",
    "pham cao thao nguyen",
    "2453801090109"  # MSSV
]

SERVICE_FILE = "tool-scan-148889daf504.json"
MAX_WORKERS = 1  # Chạy tuần tự để dễ debug và tránh lỗi
MAX_DEPTH = 5  # Quét sâu 3 cấp
MAX_FILES_PER_FOLDER = 300  # Giới hạn file/folder
REQUEST_TIMEOUT = 30
MAX_RETRIES = 3
RETRY_DELAY = 1
REQUEST_DELAY = 0.1  # Delay giữa các request
DEBUG = True  # Bật debug để xem lỗi chi tiết
# ==========================================


# ===== AUTH =====
SCOPES = [
    "https://www.googleapis.com/auth/spreadsheets.readonly",
    "https://www.googleapis.com/auth/drive.readonly"
]

creds = Credentials.from_service_account_file(SERVICE_FILE, scopes=SCOPES)
sheets_service = build("sheets", "v4", credentials=creds)
drive_service = build("drive", "v3", credentials=creds)

# Global tracking
processed_urls = set()
found_results = []
progress_counter = 0
total_links = 0


# ===== HELPER =====
def contains_keyword(text):
    """Kiểm tra text có chứa keyword nào không"""
    if not text:
        return False
    text_lower = str(text).lower()
    for keyword in KEYWORDS:
        if keyword in text_lower:
            return True
    return False


def notify_found(url, content_preview=""):
    """In thông báo ngay khi tìm thấy"""
    print(f"\n{'='*70}")
    print(f"🎯 TÌM THẤY KEYWORD!")
    print(f"URL: {url}")
    if content_preview:
        print(f"Nội dung: {content_preview[:150]}...")
    print(f"Tổng đã tìm thấy: {len(found_results) + 1} file(s)")
    print(f"{'='*70}\n")
    sys.stdout.flush()


# ===== LẤY LINKS TỪ MASTER SHEET =====
def get_links_from_master():
    print("Đang đọc master sheet...")
    result = sheets_service.spreadsheets().get(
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
    print(f"Tổng link tìm được: {len(links)}")
    return links


# ===== EXTRACT LINKS FROM SHEET =====
def extract_links_from_sheet(sheet_id):
    """Lấy tất cả links trong sheet để quét tiếp"""
    links = []
    try:
        result = sheets_service.spreadsheets().get(
            spreadsheetId=sheet_id,
            includeGridData=True
        ).execute()

        for sheet in result.get("sheets", []):
            for data in sheet.get("data", []):
                for row in data.get("rowData", []):
                    for cell in row.get("values", []):
                        runs = cell.get("textFormatRuns", [])
                        for run in runs:
                            link = run.get("format", {}).get("link", {}).get("uri")
                            if link:
                                links.append(link)
                        
                        formula = cell.get("userEnteredValue", {}).get("formulaValue", "")
                        if "HYPERLINK" in formula:
                            match = re.search(r'HYPERLINK\("([^"]+)"', formula)
                            if match:
                                links.append(match.group(1))
        return list(set(links))
    except:
        return []


# ===== LIST FILES IN DRIVE FOLDER =====
def list_files_in_folder(folder_id, depth=0):
    """Quét đệ quy folder trong Drive"""
    if depth > MAX_DEPTH:
        return []
    
    files = []
    try:
        page_token = None
        file_count = 0
        
        while True:
            response = drive_service.files().list(
                q=f"'{folder_id}' in parents and trashed=false",
                fields="nextPageToken, files(id, name, mimeType, webViewLink)",
                pageToken=page_token
            ).execute()
            
            for file in response.get('files', []):
                if file_count >= MAX_FILES_PER_FOLDER:
                    print(f"  {'  '*depth}⚠️  Giới hạn {MAX_FILES_PER_FOLDER} files")
                    return files
                
                file_count += 1
                mime_type = file.get('mimeType', '')
                file_id = file.get('id')
                file_name = file.get('name', 'Unknown')
                
                if mime_type == 'application/vnd.google-apps.folder':
                    # Quét sâu vào subfolder
                    print(f"  {'  '*depth}📁 {file_name}")
                    files.extend(list_files_in_folder(file_id, depth + 1))
                else:
                    # Chuyển thành URL để quét
                    if mime_type == 'application/vnd.google-apps.spreadsheet':
                        url = f"https://docs.google.com/spreadsheets/d/{file_id}/edit"
                    elif mime_type == 'application/vnd.google-apps.document':
                        url = f"https://docs.google.com/document/d/{file_id}/edit"
                    else:
                        url = file.get('webViewLink', f"https://drive.google.com/file/d/{file_id}/view")
                    
                    files.append(url)
            
            page_token = response.get('nextPageToken')
            if not page_token:
                break
                
        return files
    except Exception as e:
        print(f"  Lỗi list folder: {e}")
        return []


# ===== SCAN GOOGLE SHEET =====
def scan_sheet(url, depth=0):
    """Quét Google Sheet - thử cả API và download XLSX"""
    m = re.search(r"/d/([a-zA-Z0-9-_]+)", url)
    if not m:
        return None

    sid = m.group(1)
    
    # CÁCH 1: Thử dùng download XLSX (giống test.py - chắc chắn hơn)
    for retry in range(MAX_RETRIES):
        try:
            xlsx_url = f"https://docs.google.com/spreadsheets/d/{sid}/export?format=xlsx"
            r = requests.get(xlsx_url, timeout=REQUEST_TIMEOUT)

            if "application" in r.headers.get("Content-Type", ""):
                wb = openpyxl.load_workbook(BytesIO(r.content), data_only=True)
                
                for sheet in wb.worksheets:
                    for row in sheet.iter_rows(values_only=True):
                        for cell in row:
                            if cell and contains_keyword(cell):
                                notify_found(url, str(cell))
                                
                                # Extract links để quét tiếp
                                if depth < MAX_DEPTH:
                                    links = extract_links_from_sheet(sid)
                                    if links:
                                        print(f"  → Tìm thấy {len(links)} links trong sheet, quét tiếp...")
                                        for link in links:
                                            scan_one(link, depth + 1)
                                
                                return url
            return None

        except Exception as e:
            if DEBUG:
                print(f"  ⚠️  Sheet error (retry {retry+1}/{MAX_RETRIES}): {str(e)[:100]}")
            
            # Nếu download XLSX fail, thử Sheets API
            if retry == MAX_RETRIES - 1:
                # CÁCH 2: Thử Sheets API
                try:
                    result = sheets_service.spreadsheets().values().batchGet(
                        spreadsheetId=sid,
                        ranges=['A1:ZZ10000']
                    ).execute()

                    for value_range in result.get('valueRanges', []):
                        for row in value_range.get('values', []):
                            for cell in row:
                                if cell and contains_keyword(cell):
                                    notify_found(url, str(cell))
                                    return url
                except Exception as e2:
                    if DEBUG:
                        print(f"  ⚠️  Sheets API cũng fail: {str(e2)[:100]}")
            
            if retry < MAX_RETRIES - 1:
                time.sleep(RETRY_DELAY * (retry + 1))
                continue
            return None
    
    return None


# ===== SCAN GOOGLE DOC =====
def scan_doc(url, depth=0):
    """Quét Google Document - thử cả download trực tiếp và API"""
    m = re.search(r"/d/([a-zA-Z0-9-_]+)", url)
    if not m:
        return None

    did = m.group(1)
    
    for retry in range(MAX_RETRIES):
        try:
            # CÁCH 1: Download trực tiếp (giống test.py)
            txt_url = f"https://docs.google.com/document/d/{did}/export?format=txt"
            r = requests.get(txt_url, timeout=REQUEST_TIMEOUT)

            if contains_keyword(r.text):
                notify_found(url, r.text)
                return url
            return None

        except Exception as e:
            if DEBUG:
                print(f"  ⚠️  Doc error (retry {retry+1}/{MAX_RETRIES}): {str(e)[:100]}")
            
            # CÁCH 2: Thử Drive API
            if retry == MAX_RETRIES - 1:
                try:
                    request = drive_service.files().export_media(
                        fileId=did,
                        mimeType='text/plain'
                    )
                    content = request.execute().decode('utf-8')
                    if contains_keyword(content):
                        notify_found(url, content)
                        return url
                except Exception as e2:
                    if DEBUG:
                        print(f"  ⚠️  Drive API cũng fail: {str(e2)[:100]}")
            
            if retry < MAX_RETRIES - 1:
                time.sleep(RETRY_DELAY * (retry + 1))
                continue
            return None
    
    return None


# ===== SCAN DRIVE FILE =====
def scan_drive_file(url, depth=0):
    """Quét file trong Drive - download trực tiếp như test.py"""
    m = re.search(r"/d/([a-zA-Z0-9-_]+)", url)
    if not m:
        return None

    fid = m.group(1)
    
    for retry in range(MAX_RETRIES):
        try:
            # Download trực tiếp (giống test.py)
            download_url = f"https://drive.google.com/uc?export=download&id={fid}"
            r = requests.get(download_url, timeout=REQUEST_TIMEOUT)

            content_type = r.headers.get("Content-Type", "")

            # Handle Excel/spreadsheet files
            if "application/vnd.openxmlformats" in content_type:
                wb = openpyxl.load_workbook(BytesIO(r.content), data_only=True)
                for sheet in wb.worksheets:
                    for row in sheet.iter_rows(values_only=True):
                        for cell in row:
                            if cell and contains_keyword(cell):
                                notify_found(url, str(cell))
                                return url

            # Handle text files
            elif "text" in content_type:
                if contains_keyword(r.text):
                    notify_found(url, r.text)
                    return url
            
            # Try as text anyway for other types
            else:
                try:
                    if len(r.content) < 20 * 1024 * 1024:  # < 20MB
                        text_content = r.content.decode('utf-8', errors='ignore')
                        if contains_keyword(text_content):
                            notify_found(url, text_content)
                            return url
                except:
                    pass
            
            return None

        except Exception as e:
            if DEBUG:
                print(f"  ⚠️  Drive file error (retry {retry+1}/{MAX_RETRIES}): {str(e)[:100]}")
            if retry < MAX_RETRIES - 1:
                time.sleep(RETRY_DELAY * (retry + 1))
                continue
            return None
    
    return None


# ===== SCAN WEB LINK =====
def scan_web(url, depth=0):
    """Quét web page thông thường"""
    for retry in range(MAX_RETRIES):
        try:
            r = requests.get(url, timeout=REQUEST_TIMEOUT)
            if contains_keyword(r.text):
                notify_found(url, r.text)
                return url
            return None
        except Exception as e:
            if DEBUG:
                print(f"  ⚠️  Web error (retry {retry+1}/{MAX_RETRIES}): {str(e)[:100]}")
            if retry < MAX_RETRIES - 1:
                time.sleep(RETRY_DELAY * (retry + 1))
                continue
            return None
    return None


# ===== SCAN ONE URL =====
def scan_one(url, depth=0):
    """Auto-detect và scan 1 URL"""
    global processed_urls, found_results, progress_counter, total_links
    
    # Normalize URL
    url = url.split('?')[0].split('#')[0]
    
    if url in processed_urls:
        return None
    
    processed_urls.add(url)
    
    # Progress tracking
    if depth == 0:
        progress_counter += 1
        print(f"\n[{progress_counter}/{total_links}] Đang xử lý: {url}")
    else:
        print(f"{'  '*depth}→ {url}")
    
    if depth == 0:
        time.sleep(REQUEST_DELAY)

    result = None

    # Handle FOLDER - quét sâu vào Drive folder
    if "drive.google.com/drive/folders" in url:
        folder_match = re.search(r"/folders/([a-zA-Z0-9-_]+)", url)
        if folder_match:
            folder_id = folder_match.group(1)
            print(f"{'  '*depth}📂 Đang list folder...")
            files = list_files_in_folder(folder_id, depth)
            
            if files:
                print(f"{'  '*depth}   Tìm thấy {len(files)} files, đang quét...")
            
            # Quét từng file trong folder
            for file_url in files:
                file_result = scan_one(file_url, depth + 1)
                if file_result:
                    found_results.append(file_result)
        return None

    # Handle các loại file khác
    elif "spreadsheets" in url:
        result = scan_sheet(url, depth)
    elif "document" in url:
        result = scan_doc(url, depth)
    elif "drive.google.com/file" in url:
        result = scan_drive_file(url, depth)
    else:
        result = scan_web(url, depth)

    if result:
        found_results.append(result)
    
    return result


# ===== MAIN =====
def main():
    global processed_urls, found_results, progress_counter, total_links
    
    processed_urls = set()
    found_results = []
    progress_counter = 0
    
    links = get_links_from_master()
    total_links = len(links)

    print(f"\n{'='*70}")
    print(f"BẮT ĐẦU QUÉT SÂU {total_links} LINKS...")
    print(f"Cấu hình:")
    print(f"  - Keywords: {len(KEYWORDS)} biến thể")
    for i, kw in enumerate(KEYWORDS, 1):
        print(f"    {i}. \"{kw}\"")
    print(f"  - Workers: {MAX_WORKERS}")
    print(f"  - Max depth: {MAX_DEPTH} cấp")
    print(f"  - Max files/folder: {MAX_FILES_PER_FOLDER}")
    print(f"  - Timeout: {REQUEST_TIMEOUT}s")
    print(f"⚠️  Script sẽ in NGAY khi tìm thấy keyword!")
    print(f"{'='*70}\n")

    try:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            executor.map(lambda url: scan_one(url, 0), links)
    except KeyboardInterrupt:
        print("\n\n⚠️  Dừng bởi người dùng (Ctrl+C)")
    except Exception as e:
        print(f"\n\n❌ Lỗi: {e}")
    finally:
        print(f"\n{'='*70}")
        print("=== KẾT QUẢ CUỐI CÙNG ===")
        print(f"{'='*70}")
        if found_results:
            for idx, f in enumerate(found_results, 1):
                print(f"{idx}. {f}")
        else:
            print("(Không tìm thấy file nào)")

        print(f"\n{'='*70}")
        print(f"✅ Tìm thấy: {len(found_results)} file(s)")
        print(f"📊 Đã xử lý: {len(processed_urls)} URL(s)")
        print(f"📈 Tiến độ: {progress_counter}/{total_links} links gốc")
        print(f"{'='*70}")


if __name__ == "__main__":
    main()
