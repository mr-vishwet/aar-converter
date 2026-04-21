
import streamlit as st
import zipfile
import os
import shutil
import re
import json
from pathlib import Path
from datetime import datetime

# ─────────────────────────────────────────────
# Config
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="AAR Security Analyzer",
    page_icon="🔐",
    layout="wide"
)

SUSPICIOUS_PATTERNS = {
    "Hardcoded Hex Bytes": r'0x[0-9A-Fa-f]{2}[uU]?',
    "UByteArray Literals": r'ubyteArrayOf\s*\(',
    "ByteArray Literals": r'byteArrayOf\s*\(',
    "Vendor/Product ID": r'(VENDOR_ID|PRODUCT_ID|vendorId|productId)\s*[=:]\s*0x[0-9A-Fa-f]+',
    "HID Report ID": r'HIDReportID|reportID|REPORT_ID',
    "Command Bytes": r'(CMD|COMMAND|SubCmd|SUB_CMD|E7Cmd)',
    "Frequency Region": r'(FrequencyRegion|FREQUENCY|freqName|N5,0[1-9A-F])',
    "Loop Commands": r'(LoopCmd|LOOP_CMD|turnOn|turnOff|Inventory)',
    "Protocol Constants": r'(STX|ETX|E7Byte|USBModeBit|AutoReadFlag|ReadCardFlag)',
    "USB Connection": r'(UsbManager|UsbDevice|UsbDeviceConnection|claimInterface|bulkTransfer)',
    "Timing Constants": r'(SHORT_DELAY|LOOP_DELAY|CONNECTION_TIMEOUT|READ_TIMEOUT)',
    "Hardcoded Strings": r'"(N[0-9],[0-9A-F]{2}|\\x[0-9A-Fa-f]{2})"',
    "Power Encoding": r'(setUhfPower|UhfPowerCmd|powerCode)',
    "Tag Memory Bank": r'(bank\s*=\s*[0-9]|EPC|TID|USER|RESERVED)',
}

OBFUSCATION_INDICATORS = {
    "Good": r'^[a-z](\.[a-z0-9]+)*$',       # short obfuscated names like a.b.c
    "Bad":  r'(E7umfConstants|UHFReaderManager|E7umfLibrary|HIDReportID|USBSubCmd|FrequencyRegion)',
}

SEVERITY = {
    "Hardcoded Hex Bytes": "🔴 HIGH",
    "UByteArray Literals": "🔴 HIGH",
    "ByteArray Literals": "🔴 HIGH",
    "Vendor/Product ID": "🔴 HIGH",
    "HID Report ID": "🔴 HIGH",
    "Command Bytes": "🔴 HIGH",
    "Frequency Region": "🟠 MEDIUM",
    "Loop Commands": "🟠 MEDIUM",
    "Protocol Constants": "🔴 HIGH",
    "USB Connection": "🟠 MEDIUM",
    "Timing Constants": "🟡 LOW",
    "Hardcoded Strings": "🔴 HIGH",
    "Power Encoding": "🟠 MEDIUM",
    "Tag Memory Bank": "🟡 LOW",
}

# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def extract_aar(aar_path: str, out_dir: str) -> dict:
    result = {"aar_zip": None, "classes_jar": None, "jar_extracted": None, "files": []}
    aar_zip = os.path.join(out_dir, "aar_contents")
    os.makedirs(aar_zip, exist_ok=True)
    with zipfile.ZipFile(aar_path, 'r') as z:
        z.extractall(aar_zip)
        result["files"] = z.namelist()
    result["aar_zip"] = aar_zip

    classes_jar = os.path.join(aar_zip, "classes.jar")
    if os.path.exists(classes_jar):
        result["classes_jar"] = classes_jar
        jar_out = os.path.join(out_dir, "classes_jar_contents")
        os.makedirs(jar_out, exist_ok=True)
        with zipfile.ZipFile(classes_jar, 'r') as z:
            z.extractall(jar_out)
        result["jar_extracted"] = jar_out
    return result


def list_class_files(jar_dir: str) -> list:
    class_files = []
    for root, _, files in os.walk(jar_dir):
        for f in files:
            if f.endswith(".class"):
                full = os.path.join(root, f)
                rel = os.path.relpath(full, jar_dir)
                class_files.append(rel)
    return class_files


def check_obfuscation(class_files: list) -> dict:
    obfuscated = []
    readable = []
    for cf in class_files:
        parts = Path(cf).stem.split("$")
        name = parts[-1]
        if re.match(r'^[a-zA-Z]{1,2}$', name) or re.match(r'^[a-z][0-9]?$', name):
            obfuscated.append(cf)
        else:
            readable.append(cf)
    score = int((len(obfuscated) / max(len(class_files), 1)) * 100)
    return {"obfuscated": obfuscated, "readable": readable, "score": score}


def scan_class_names_for_vulnerabilities(class_files: list) -> list:
    hits = []
    for cf in class_files:
        for pattern_name, pattern in SUSPICIOUS_PATTERNS.items():
            if re.search(pattern, cf):
                hits.append({
                    "file": cf,
                    "pattern": pattern_name,
                    "severity": SEVERITY.get(pattern_name, "🟡 LOW")
                })
    return hits


def check_readable_internal_classes(class_files: list) -> list:
    internal_keywords = [
        "E7umfConstants", "UHFReaderManager", "E7umfLibrary",
        "HIDReportID", "USBSubCmd", "FrequencyRegion",
        "UsbHidConnectionManager", "ProtocolParser", "CommandFrameFactory",
        "HidFrameBuilder", "UhfReaderRepository"
    ]
    exposed = []
    for cf in class_files:
        for kw in internal_keywords:
            if kw in cf:
                exposed.append({"class": cf, "keyword": kw})
    return exposed


def make_zip_from_dir(src_dir: str, zip_path: str):
    with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(src_dir):
            for file in files:
                full = os.path.join(root, file)
                arcname = os.path.relpath(full, src_dir)
                zf.write(full, arcname)


# ─────────────────────────────────────────────
# UI
# ─────────────────────────────────────────────

st.title("🔐 AAR Security Analyzer")
st.caption("Upload your `.aar` file to analyze obfuscation coverage and detect protocol vulnerabilities.")

uploaded = st.file_uploader("Upload .aar file", type=["aar"])

if uploaded:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    work_dir = f"aar_analysis_{ts}"
    os.makedirs(work_dir, exist_ok=True)

    aar_path = os.path.join(work_dir, uploaded.name)
    with open(aar_path, "wb") as f:
        f.write(uploaded.read())

    st.success(f"✅ Uploaded: `{uploaded.name}` ({round(os.path.getsize(aar_path)/1024, 1)} KB)")

    with st.spinner("Extracting and analyzing..."):
        extraction = extract_aar(aar_path, work_dir)

    # ── Tabs ──────────────────────────────────
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "📦 AAR Contents",
        "🔍 Obfuscation Score",
        "🚨 Vulnerabilities",
        "🛡️ Internal Class Exposure",
        "⬇️ Download ZIP"
    ])

    class_files = list_class_files(extraction["jar_extracted"]) if extraction["jar_extracted"] else []
    obf_result = check_obfuscation(class_files)
    vuln_hits = scan_class_names_for_vulnerabilities(class_files)
    exposed = check_readable_internal_classes(class_files)

    # ── Tab 1: AAR Contents ───────────────────
    with tab1:
        st.subheader("📦 AAR File Structure")
        col1, col2, col3 = st.columns(3)
        col1.metric("Total Files in AAR", len(extraction["files"]))
        col2.metric("Total .class Files", len(class_files))
        col3.metric("classes.jar Found", "✅ Yes" if extraction["classes_jar"] else "❌ No")

        st.markdown("**AAR Contents:**")
        for f in extraction["files"]:
            st.code(f, language=None)

        if class_files:
            st.markdown("**All .class Files (first 80):**")
            for cf in class_files[:80]:
                st.code(cf, language=None)
            if len(class_files) > 80:
                st.info(f"... and {len(class_files) - 80} more class files")

    # ── Tab 2: Obfuscation Score ──────────────
    with tab2:
        st.subheader("🔍 Obfuscation Coverage")

        score = obf_result["score"]
        if score >= 70:
            color = "green"
            verdict = "✅ Good obfuscation coverage"
        elif score >= 40:
            color = "orange"
            verdict = "⚠️ Partial obfuscation — internals still readable"
        else:
            color = "red"
            verdict = "🔴 Weak obfuscation — most classes are readable"

        st.markdown(f"### Obfuscation Score: `{score}%`")
        st.progress(score / 100)
        st.markdown(f"**Verdict:** {verdict}")

        col1, col2 = st.columns(2)
        with col1:
            st.markdown(f"**✅ Obfuscated Classes ({len(obf_result['obfuscated'])}):**")
            for c in obf_result["obfuscated"][:40]:
                st.code(c, language=None)
        with col2:
            st.markdown(f"**⚠️ Readable Classes ({len(obf_result['readable'])}):**")
            for c in obf_result["readable"][:40]:
                st.code(c, language=None)

    # ── Tab 3: Vulnerabilities ────────────────
    with tab3:
        st.subheader("🚨 Vulnerability Scan")

        if not vuln_hits:
            st.success("✅ No vulnerability patterns detected in class names.")
        else:
            high   = [v for v in vuln_hits if "HIGH"   in v["severity"]]
            medium = [v for v in vuln_hits if "MEDIUM" in v["severity"]]
            low    = [v for v in vuln_hits if "LOW"    in v["severity"]]

            col1, col2, col3 = st.columns(3)
            col1.metric("🔴 HIGH",   len(high))
            col2.metric("🟠 MEDIUM", len(medium))
            col3.metric("🟡 LOW",    len(low))

            for severity_label, group in [("🔴 HIGH", high), ("🟠 MEDIUM", medium), ("🟡 LOW", low)]:
                if group:
                    st.markdown(f"#### {severity_label} ({len(group)} hits)")
                    for hit in group:
                        with st.expander(f"`{hit['pattern']}` — {Path(hit['file']).name}"):
                            st.code(hit["file"], language=None)
                            st.caption(f"Pattern matched: `{hit['pattern']}`")

    # ── Tab 4: Internal Exposure ──────────────
    with tab4:
        st.subheader("🛡️ Internal SDK Class Exposure")
        st.caption("These are internal classes that should NOT be readable after obfuscation.")

        if not exposed:
            st.success("✅ No internal SDK class names exposed. Obfuscation is protecting internals.")
        else:
            st.error(f"🔴 {len(exposed)} internal class(es) still readable — obfuscation incomplete.")
            for item in exposed:
                with st.expander(f"`{item['keyword']}` found in class path"):
                    st.code(item["class"], language=None)
                    st.warning(f"Keyword `{item['keyword']}` is visible after decompilation.")

        st.divider()
        st.markdown("#### 📋 Recommended Remediation Checklist")
        remediations = [
            ("isMinifyEnabled = true in build.gradle.kts",         "E7umfConstants, UHFReaderManager internals will be renamed"),
            ("Surgical proguard-rules.pro (only keep public API)",  "Stops over-keeping internal constants"),
            ("Dynamic byte array construction (get() properties)",  "FrequencyRegion, LoopCmd, UhfPowerCmd — no static hex literals"),
            ("Split VENDOR_ID / PRODUCT_ID with XOR masking",       "Device fingerprint hidden from decompilers"),
            ("Move critical logic to NDK (.so file)",               "Protocol logic unreadable even with full decompilation"),
            ("Anti-debug / integrity check at runtime",             "Prevents dynamic analysis and hooking"),
        ]
        for title, detail in remediations:
            with st.expander(f"🔲 {title}"):
                st.caption(detail)

    # ── Tab 5: Download ZIP ───────────────────
    with tab5:
        st.subheader("⬇️ Download Extracted Contents")

        # 1. Download original AAR renamed as .zip
        with open(aar_path, "rb") as f:
            st.download_button(
                label="⬇️ Download .aar as .zip",
                data=f,
                file_name=f"{Path(uploaded.name).stem}.zip",
                mime="application/zip"
            )

        st.divider()

        # 2. Download extracted AAR contents as .zip
        zip_out = os.path.join(work_dir, f"{Path(uploaded.name).stem}_extracted.zip")
        make_zip_from_dir(extraction["aar_zip"], zip_out)

        with open(zip_out, "rb") as f:
            st.download_button(
                label="⬇️ Download AAR Contents as .zip",
                data=f,
                file_name=f"{Path(uploaded.name).stem}_extracted.zip",
                mime="application/zip"
            )

        # 3. Download classes.jar contents as .zip
        if extraction["jar_extracted"]:
            jar_zip = os.path.join(work_dir, f"{Path(uploaded.name).stem}_classes.zip")
            make_zip_from_dir(extraction["jar_extracted"], jar_zip)
            with open(jar_zip, "rb") as f:
                st.download_button(
                    label="⬇️ Download classes.jar Contents as .zip",
                    data=f,
                    file_name=f"{Path(uploaded.name).stem}_classes.zip",
                    mime="application/zip"
                )

        st.divider()

        # 4. Export JSON report
        report = {
            "file": uploaded.name,
            "analyzed_at": ts,
            "obfuscation_score": obf_result["score"],
            "total_classes": len(class_files),
            "obfuscated_count": len(obf_result["obfuscated"]),
            "readable_count": len(obf_result["readable"]),
            "vulnerability_hits": len(vuln_hits),
            "exposed_internals": len(exposed),
            "vulnerabilities": vuln_hits,
            "exposed_classes": exposed,
        }
        st.download_button(
            label="⬇️ Download Analysis Report as JSON",
            data=json.dumps(report, indent=2),
            file_name=f"{Path(uploaded.name).stem}_security_report.json",
            mime="application/json"
        )
        st.subheader("⬇️ Download Extracted Contents")

        zip_out = os.path.join(work_dir, f"{Path(uploaded.name).stem}_extracted.zip")
        make_zip_from_dir(extraction["aar_zip"], zip_out)

        with open(zip_out, "rb") as f:
            st.download_button(
                label="⬇️ Download AAR Contents as .zip",
                data=f,
                file_name=f"{Path(uploaded.name).stem}_extracted.zip",
                mime="application/zip"
            )

        if extraction["jar_extracted"]:
            jar_zip = os.path.join(work_dir, f"{Path(uploaded.name).stem}_classes.zip")
            make_zip_from_dir(extraction["jar_extracted"], jar_zip)
            with open(jar_zip, "rb") as f:
                st.download_button(
                    label="⬇️ Download classes.jar Contents as .zip",
                    data=f,
                    file_name=f"{Path(uploaded.name).stem}_classes.zip",
                    mime="application/zip"
                )

        # Export JSON report
        report = {
            "file": uploaded.name,
            "analyzed_at": ts,
            "obfuscation_score": obf_result["score"],
            "total_classes": len(class_files),
            "obfuscated_count": len(obf_result["obfuscated"]),
            "readable_count": len(obf_result["readable"]),
            "vulnerability_hits": len(vuln_hits),
            "exposed_internals": len(exposed),
            "vulnerabilities": vuln_hits,
            "exposed_classes": exposed,
        }
        st.download_button(
            label="⬇️ Download Analysis Report as JSON",
            data=json.dumps(report, indent=2),
            file_name=f"{Path(uploaded.name).stem}_security_report.json",
            mime="application/json"
        )

    # Cleanup temp dir
    shutil.rmtree(work_dir, ignore_errors=True)
