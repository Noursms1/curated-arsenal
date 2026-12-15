# -*- coding: utf-8 -*-
import os
import json
import glob

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.join(BASE_DIR, "data", "scripts")
REVIEWS_DIR = os.path.join(BASE_DIR, "data", "reviews")
TOOLS_JSON = os.path.join(BASE_DIR, "data", "tools.json")

def format_name(filename):
    # بيحول اسم الملف زي dns_resolver.py لاسم زي Dns Resolver
    name = os.path.splitext(filename)[0]
    return " ".join([word.capitalize() for word in name.replace('-', '_').split('_')])

def build_json():
    # Additive on purpose. Rebuilding from scratch used to wipe the registry
    # metadata (version, function_group, deprecated, replaced_by,
    # merge_status) that scripts/apply_registry.py adds, and to drop any
    # hand-tuned record. Existing entries are kept as they are.
    existing = {}
    if os.path.exists(TOOLS_JSON):
        try:
            with open(TOOLS_JSON, "r", encoding="utf-8") as f:
                for tool in json.load(f).get("tools", []):
                    existing[tool.get("id")] = tool
        except (OSError, ValueError):
            print("[!] tools.json could not be read; it will be rebuilt.")
    tools_list = []
    
    # التأكد إن الفولدرات موجودة
    if not os.path.exists(SCRIPTS_DIR):
        print("[!] Scripts folder not found.")
        return

    py_files = glob.glob(os.path.join(SCRIPTS_DIR, "*.py"))
    print(f"[*] Found {len(py_files)} scripts. Building tools.json...")

    added = 0
    kept = 0
    for py_file in py_files:
        filename = os.path.basename(py_file)
        tool_id = os.path.splitext(filename)[0]

        if tool_id in existing:
            tools_list.append(existing[tool_id])
            kept += 1
            continue
        added += 1
        
        # هل فيه ملف مراجعة؟
        review_file = os.path.join(REVIEWS_DIR, tool_id + ".md")
        has_review = os.path.exists(review_file)
        
        tool_data = {
            "id": tool_id,
            "name": format_name(filename),
            "category": "General", # تقدر تغيرها بعدين
            "description": "أداة مضافة تلقائياً من الترسانة. (راجع ملف المراجعة للتفاصيل).",
            "language": "Python",
            "file_path": f"data/scripts/{filename}",
            "review_path": f"data/reviews/{tool_id}.md" if has_review else "",
            "usage": f"python {filename} [args]",
            "tags": ["Auto-Added", "Python"],
            "author": "NSMSO",
            "confidence_score": 90 if has_review else 50,
            "created_at": "2026-10-24"
        }
        tools_list.append(tool_data)
        
        status = "✅ With Review" if has_review else "⚠️ Missing Review"
        print(f"  -> Added: {tool_id} ({status})")

    # Keep the registry in one stable order so a rebuild is a no-op diff.
    tools_list.sort(key=lambda item: (item.get("function_group") or "", item.get("id") or ""))

    # حفظ الملف
    with open(TOOLS_JSON, "w", encoding="utf-8") as f:
        json.dump({"tools": tools_list}, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(f"\n[✅] tools.json now holds {len(tools_list)} tools ({added} added, {kept} kept).")
    print("[*] Restart the Flask server to see the changes.")

if __name__ == "__main__":
    build_json()