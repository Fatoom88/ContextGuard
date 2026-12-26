import sqlite3
from contextlib import contextmanager
from pathlib import Path
from io import BytesIO
import zipfile

import streamlit as st
import pandas as pd
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from pypdf import PdfReader
from docx import Document

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR / "contextguard_mvp.db"
MAX_FILE_SIZE = 25 * 1024 * 1024
ALLOWED_TYPES = {"xlsx": "XLSX", "csv": "CSV", "pdf": "PDF", "docx": "DOCX"}
ph = PasswordHasher()


@contextmanager
def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def initialize_database():
    schema = """
    CREATE TABLE IF NOT EXISTS Users (
        User_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Username TEXT NOT NULL COLLATE NOCASE UNIQUE,
        Password_Hash TEXT NOT NULL,
        Created_At TEXT NOT NULL DEFAULT (datetime('now')),
        Account_Status TEXT NOT NULL DEFAULT 'Active'
            CHECK (Account_Status IN ('Active', 'Locked', 'Disabled')),
        CHECK (length(trim(Username)) BETWEEN 4 AND 20),
        CHECK (Username NOT GLOB '*[^A-Za-z0-9]*')
    );
    CREATE TABLE IF NOT EXISTS Security_Question_Catalog (
        Question_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Question_Text TEXT NOT NULL UNIQUE,
        Is_Active INTEGER NOT NULL DEFAULT 1 CHECK (Is_Active IN (0, 1))
    );
    CREATE TABLE IF NOT EXISTS User_Security_Answers (
        User_ID INTEGER NOT NULL,
        Question_ID INTEGER NOT NULL,
        Answer_Hash TEXT NOT NULL,
        Created_At TEXT NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (User_ID, Question_ID),
        FOREIGN KEY (User_ID) REFERENCES Users(User_ID) ON DELETE CASCADE,
        FOREIGN KEY (Question_ID) REFERENCES Security_Question_Catalog(Question_ID)
    );
    CREATE TABLE IF NOT EXISTS Assessments (
        Assessment_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        User_ID INTEGER NOT NULL,
        File_Name TEXT NOT NULL,
        File_Type TEXT NOT NULL CHECK (File_Type IN ('XLSX', 'CSV', 'PDF', 'DOCX')),
        File_Size_Bytes INTEGER NOT NULL
            CHECK (File_Size_Bytes > 0 AND File_Size_Bytes <= 26214400),
        Recipient_Type TEXT,
        Authorization_Status TEXT
            CHECK (Authorization_Status IN ('Authorized', 'Not Authorized', 'Unknown')),
        Sharing_Method TEXT,
        Sharing_Purpose TEXT,
        Risk_Score INTEGER CHECK (Risk_Score BETWEEN 0 AND 100),
        Risk_Level TEXT CHECK (Risk_Level IN ('Low', 'Medium', 'High')),
        Assessment_Status TEXT NOT NULL
            CHECK (Assessment_Status IN ('Completed', 'Needs Review', 'Failed')),
        Created_At TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY (User_ID) REFERENCES Users(User_ID) ON DELETE CASCADE,
        CHECK (
            (Assessment_Status = 'Completed' AND Risk_Score IS NOT NULL AND Risk_Level IS NOT NULL)
            OR
            (Assessment_Status IN ('Needs Review', 'Failed') AND Risk_Score IS NULL)
        )
    );
    CREATE TABLE IF NOT EXISTS Sensitive_Findings (
        Finding_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Assessment_ID INTEGER NOT NULL,
        Data_Category TEXT NOT NULL,
        Sensitivity_Level TEXT NOT NULL
            CHECK (Sensitivity_Level IN ('Public', 'Internal', 'Confidential', 'Highly Sensitive')),
        Occurrences_Count INTEGER NOT NULL DEFAULT 1 CHECK (Occurrences_Count >= 0),
        FOREIGN KEY (Assessment_ID) REFERENCES Assessments(Assessment_ID) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS Recommendations (
        Recommendation_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Assessment_ID INTEGER NOT NULL,
        Recommendation_Text TEXT NOT NULL,
        Priority TEXT NOT NULL CHECK (Priority IN ('Low', 'Medium', 'High', 'Critical')),
        Reason TEXT,
        FOREIGN KEY (Assessment_ID) REFERENCES Assessments(Assessment_ID) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS Assessment_Factors (
        Factor_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Assessment_ID INTEGER NOT NULL,
        Factor_Name TEXT NOT NULL,
        Factor_Value TEXT,
        Factor_Weight REAL CHECK (Factor_Weight BETWEEN 0 AND 1),
        Factor_Contribution REAL,
        FOREIGN KEY (Assessment_ID) REFERENCES Assessments(Assessment_ID) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_assessments_user_created
        ON Assessments(User_ID, Created_At DESC);
    CREATE INDEX IF NOT EXISTS idx_findings_assessment
        ON Sensitive_Findings(Assessment_ID);
    CREATE INDEX IF NOT EXISTS idx_recommendations_assessment
        ON Recommendations(Assessment_ID);
    CREATE INDEX IF NOT EXISTS idx_factors_assessment
        ON Assessment_Factors(Assessment_ID);
    """
    questions = [
        "What was the name of your first school?",
        "What was the name of your first pet?",
        "In which city were you born?",
        "What was the first book you remember reading?",
        "What was the name of your childhood best friend?",
    ]
    with get_connection() as conn:
        conn.executescript(schema)
        conn.executemany(
            "INSERT OR IGNORE INTO Security_Question_Catalog (Question_Text) VALUES (?)",
            [(q,) for q in questions],
        )


def valid_username(username):
    return 4 <= len(username) <= 20 and username.isascii() and username.isalnum()


def valid_password(password):
    return len(password) >= 8


def get_questions():
    with get_connection() as conn:
        return conn.execute(
            "SELECT Question_ID, Question_Text FROM Security_Question_Catalog "
            "WHERE Is_Active = 1 ORDER BY Question_ID"
        ).fetchall()


def register_user(username, password, q1_id, answer1, q2_id, answer2):
    if not valid_username(username):
        return False, "اسم المستخدم يجب أن يكون 4–20 حرفًا أو رقمًا إنجليزيًا، دون مسافات."
    if not valid_password(password):
        return False, "كلمة المرور يجب ألا تقل عن 8 أحرف."
    if q1_id == q2_id:
        return False, "اختاري سؤالين مختلفين."
    if not answer1.strip() or not answer2.strip():
        return False, "يرجى إدخال إجابة السؤالين."
    try:
        with get_connection() as conn:
            cursor = conn.execute(
                "INSERT INTO Users (Username, Password_Hash) VALUES (?, ?)",
                (username.strip(), ph.hash(password)),
            )
            uid = cursor.lastrowid
            conn.executemany(
                "INSERT INTO User_Security_Answers (User_ID, Question_ID, Answer_Hash) VALUES (?, ?, ?)",
                [
                    (uid, q1_id, ph.hash(answer1.strip().casefold())),
                    (uid, q2_id, ph.hash(answer2.strip().casefold())),
                ],
            )
        return True, "تم إنشاء الحساب بنجاح. يمكنك تسجيل الدخول الآن."
    except sqlite3.IntegrityError:
        return False, "تعذر إنشاء الحساب. قد يكون اسم المستخدم مستخدمًا بالفعل."


def authenticate(username, password):
    with get_connection() as conn:
        user = conn.execute(
            "SELECT User_ID, Username, Password_Hash, Account_Status "
            "FROM Users WHERE Username = ? COLLATE NOCASE",
            (username.strip(),),
        ).fetchone()
    if not user or user["Account_Status"] != "Active":
        return None
    try:
        ph.verify(user["Password_Hash"], password)
        if ph.check_needs_rehash(user["Password_Hash"]):
            with get_connection() as conn:
                conn.execute(
                    "UPDATE Users SET Password_Hash = ? WHERE User_ID = ?",
                    (ph.hash(password), user["User_ID"]),
                )
        return {"user_id": user["User_ID"], "username": user["Username"]}
    except (VerifyMismatchError, VerificationError):
        return None


def load_recovery_questions(username):
    with get_connection() as conn:
        user = conn.execute(
            "SELECT User_ID FROM Users WHERE Username = ? COLLATE NOCASE",
            (username.strip(),),
        ).fetchone()
        if not user:
            return None, []
        rows = conn.execute(
            """
            SELECT c.Question_ID, c.Question_Text, a.Answer_Hash
            FROM User_Security_Answers a
            JOIN Security_Question_Catalog c ON c.Question_ID = a.Question_ID
            WHERE a.User_ID = ? ORDER BY c.Question_ID
            """,
            (user["User_ID"],),
        ).fetchall()
    return user["User_ID"], rows


def reset_password(user_id, rows, answer1, answer2, new_password):
    if not valid_password(new_password):
        return False, "كلمة المرور الجديدة يجب ألا تقل عن 8 أحرف."
    if len(rows) != 2:
        return False, "لا يمكن إتمام الاستعادة."
    try:
        ph.verify(rows[0]["Answer_Hash"], answer1.strip().casefold())
        ph.verify(rows[1]["Answer_Hash"], answer2.strip().casefold())
    except (VerifyMismatchError, VerificationError):
        return False, "الإجابات غير صحيحة. تعذر استعادة كلمة المرور."
    with get_connection() as conn:
        conn.execute(
            "UPDATE Users SET Password_Hash = ? WHERE User_ID = ?",
            (ph.hash(new_password), user_id),
        )
    return True, "تم تحديث كلمة المرور. يمكنك تسجيل الدخول."


def show_login():
    st.subheader("تسجيل الدخول")
    with st.form("login_form"):
        username = st.text_input("اسم المستخدم")
        password = st.text_input("كلمة المرور", type="password")
        submitted = st.form_submit_button("دخول", use_container_width=True)
    if submitted:
        user = authenticate(username, password)
        if user:
            st.session_state["user"] = user
            st.rerun()
        else:
            st.error("بيانات الدخول غير صحيحة أو الحساب غير نشط.")


def show_register():
    st.subheader("إنشاء حساب")
    questions = get_questions()
    labels = {r["Question_ID"]: r["Question_Text"] for r in questions}
    ids = list(labels.keys())
    with st.form("register_form"):
        username = st.text_input("اسم المستخدم (4–20 حرفًا أو رقمًا إنجليزيًا)")
        password = st.text_input("كلمة المرور (8 أحرف على الأقل)", type="password")
        confirm = st.text_input("تأكيد كلمة المرور", type="password")
        st.markdown("**سؤال الأمان الأول**")
        q1 = st.selectbox("اختاري السؤال الأول", ids, format_func=lambda x: labels[x])
        a1 = st.text_input("إجابة السؤال الأول")
        st.markdown("**سؤال الأمان الثاني**")
        q2_options = [x for x in ids if x != q1]
        q2 = st.selectbox("اختاري السؤال الثاني", q2_options, format_func=lambda x: labels[x])
        a2 = st.text_input("إجابة السؤال الثاني")
        submitted = st.form_submit_button("إنشاء الحساب", use_container_width=True)
    if submitted:
        if password != confirm:
            st.error("كلمتا المرور غير متطابقتين.")
        else:
            ok, message = register_user(username, password, q1, a1, q2, a2)
            (st.success if ok else st.error)(message)


def show_recovery():
    st.subheader("استعادة كلمة المرور")
    username = st.text_input("اسم المستخدم", key="recovery_username")
    if st.button("عرض أسئلة الأمان", use_container_width=True):
        uid, rows = load_recovery_questions(username)
        if uid is None or len(rows) != 2:
            st.error("تعذر التحقق من الحساب أو أسئلة الأمان.")
            st.session_state.pop("recovery_data", None)
        else:
            st.session_state["recovery_data"] = {"user_id": uid, "rows": [dict(r) for r in rows]}
    data = st.session_state.get("recovery_data")
    if data:
        rows = data["rows"]
        with st.form("recovery_form"):
            a1 = st.text_input(rows[0]["Question_Text"])
            a2 = st.text_input(rows[1]["Question_Text"])
            new_password = st.text_input("كلمة المرور الجديدة", type="password")
            confirm = st.text_input("تأكيد كلمة المرور الجديدة", type="password")
            submitted = st.form_submit_button("تحديث كلمة المرور", use_container_width=True)
        if submitted:
            if new_password != confirm:
                st.error("كلمتا المرور غير متطابقتين.")
            else:
                ok, message = reset_password(data["user_id"], rows, a1, a2, new_password)
                (st.success if ok else st.error)(message)
                if ok:
                    st.session_state.pop("recovery_data", None)


def validate_file(uploaded_file):
    name = uploaded_file.name
    ext = Path(name).suffix.lower().lstrip(".")
    if ext not in ALLOWED_TYPES:
        raise ValueError("نوع الملف غير مدعوم. الأنواع المسموحة: XLSX, CSV, PDF, DOCX.")
    data = uploaded_file.getvalue()
    if not data:
        raise ValueError("الملف فارغ.")
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("حجم الملف أكبر من الحد المسموح (25 MB).")
    if ext == "pdf" and not data.startswith(b"%PDF-"):
        raise ValueError("محتوى الملف لا يبدو كملف PDF صالح.")
    if ext in {"xlsx", "docx"} and not zipfile.is_zipfile(BytesIO(data)):
        raise ValueError("بنية الملف غير صالحة أو لا تطابق امتداده.")
    if ext == "csv":
        try:
            data.decode("utf-8-sig")
        except UnicodeDecodeError:
            try:
                data.decode("cp1256")
            except UnicodeDecodeError:
                raise ValueError("تعذر قراءة ترميز ملف CSV. احفظيه بترميز UTF-8 ثم أعيدي المحاولة.")
    return ext, data


def extract_file(ext, data):
    if ext == "csv":
        try:
            df = pd.read_csv(BytesIO(data), dtype=str, keep_default_na=False, encoding="utf-8-sig")
        except UnicodeDecodeError:
            df = pd.read_csv(BytesIO(data), dtype=str, keep_default_na=False, encoding="cp1256")
        return {"kind": "table", "data": df, "summary": f"{len(df)} صفوف و{len(df.columns)} أعمدة"}
    if ext == "xlsx":
        df = pd.read_excel(BytesIO(data), dtype=str, keep_default_na=False, engine="openpyxl")
        return {"kind": "table", "data": df, "summary": f"{len(df)} صفوف و{len(df.columns)} أعمدة"}
    if ext == "pdf":
        reader = PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted:
            raise ValueError("ملفات PDF المحمية بكلمة مرور غير مدعومة حاليًا.")
        pages = []
        for page in reader.pages:
            pages.append(page.extract_text() or "")
        content = "\n\n".join(pages).strip()
        return {"kind": "text", "data": content, "summary": f"{len(reader.pages)} صفحات"}
    if ext == "docx":
        doc = Document(BytesIO(data))
        parts = [p.text for p in doc.paragraphs if p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                parts.append(" | ".join(cell.text.strip() for cell in row.cells))
        content = "\n".join(parts).strip()
        return {"kind": "text", "data": content, "summary": f"{len(doc.paragraphs)} فقرات و{len(doc.tables)} جداول"}
    raise ValueError("نوع الملف غير مدعوم.")


def show_file_upload():
    st.header("رفع ملف للتحليل")
    st.write("ارفعي ملفًا لفحص سلامته واستخراج محتواه. تتم المعالجة داخل التطبيق، ولا نرسل الملف إلى خدمات ذكاء اصطناعي خارجية.")
    uploaded = st.file_uploader(
        "اختاري ملفًا",
        type=["xlsx", "csv", "pdf", "docx"],
        help="الأنواع المدعومة: XLSX, CSV, PDF, DOCX — الحد الأقصى 25 MB.",
    )
    if uploaded is not None:
        st.caption(f"الملف: {uploaded.name} | الحجم: {uploaded.size / (1024 * 1024):.2f} MB")
        if st.button("التحقق واستخراج المحتوى", type="primary", use_container_width=True):
            try:
                ext, data = validate_file(uploaded)
                result = extract_file(ext, data)
                st.session_state["last_extraction"] = {
                    "name": uploaded.name,
                    "type": ALLOWED_TYPES[ext],
                    "size": len(data),
                    "result": result,
                }
                st.success("تم التحقق من الملف واستخراج محتواه بنجاح.")
            except Exception as exc:
                st.session_state.pop("last_extraction", None)
                st.error(f"تعذر معالجة الملف: {exc}")
    result_data = st.session_state.get("last_extraction")
    if result_data:
        st.divider()
        st.subheader("نتيجة الاستخراج")
        st.write(f"**اسم الملف:** {result_data['name']}")
        st.write(f"**النوع:** {result_data['type']}")
        st.write(f"**الحجم:** {result_data['size'] / (1024 * 1024):.2f} MB")
        st.write(f"**ملخص المحتوى:** {result_data['result']['summary']}")
        if result_data["result"]["kind"] == "table":
            df = result_data["result"]["data"]
            st.dataframe(df.head(20), use_container_width=True)
            if len(df) > 20:
                st.caption("يتم عرض أول 20 صفًا فقط كمعاينة.")
        else:
            content = result_data["result"]["data"]
            if content:
                st.text_area("النص المستخرج (معاينة)", content[:8000], height=260)
                if len(content) > 8000:
                    st.caption("المعاينة تعرض أول 8,000 حرف فقط.")
            else:
                st.warning("لم يتم العثور على نص قابل للاستخراج. قد يكون PDF ممسوحًا ضوئيًا؛ OCR غير متاح في نسخة MVP الحالية.")
        st.info("ملاحظة: هذه المرحلة تستخرج المحتوى فقط؛ لم نبدأ بعد باكتشاف البيانات الحساسة أو حساب مستوى المخاطر.")


def main():
    st.set_page_config(page_title="ContextGuard", page_icon="🛡️", layout="wide")
    initialize_database()
    st.title("🛡️ ContextGuard")
    st.caption("Context-Aware Information Sharing Security System")
    user = st.session_state.get("user")
    if user:
        left, right = st.columns([4, 1])
        with left:
            st.success(f"مرحبًا، {user['username']}")
        with right:
            if st.button("تسجيل الخروج", use_container_width=True):
                st.session_state.pop("user", None)
                st.session_state.pop("last_extraction", None)
                st.rerun()
        show_file_upload()
        return

    tab_login, tab_register, tab_recovery = st.tabs(
        ["تسجيل الدخول", "إنشاء حساب", "استعادة كلمة المرور"]
    )
    with tab_login:
        show_login()
    with tab_register:
        show_register()
    with tab_recovery:
        show_recovery()


if __name__ == "__main__":
    main()
