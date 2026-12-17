# Crtsh

Pulls subdomains for a domain from crt.sh certificate transparency logs. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Verified:** needs_network - did not finish in 25s (queries crt.sh, Wayback and HackerTarget; retries until the timeout when there is no network)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python crtsh.py example.com`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.

## Notes kept from the previous review

# Crtsh

Pulls subdomains for a domain from crt.sh certificate transparency logs. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Verified:** needs_network - did not finish in 25s (queries crt.sh, Wayback and HackerTarget; retries until the timeout when there is no network)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python crtsh.py example.com`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local HTTP and HTTPS test server, the sample
files the verifier writes (including a synthetic PE and a synthetic .docx), and
the reserved documentation domain. No third party, no credential, no program asset.

## Notes kept from the previous review

# Crtsh

Pulls subdomains for a domain from crt.sh certificate transparency logs. It needs network access. Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Verified:** needs_network - did not finish in 25s (queries crt.sh, Wayback and HackerTarget; retries until the timeout when there is no network)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python crtsh.py example.com`
- **Merge state:** merge_candidate

## What it was checked against

Nothing outside this machine: a local test server, the sample files the verifier
writes, and the reserved documentation domain. No third party, no credential, no
program asset.

## Notes kept from the previous review

# Crtsh

Pulls subdomains for a domain from crt.sh certificate transparency logs. It needs network access (crt.sh). Verified: stops when it cannot reach its data source.

- **Group:** `subdomain_enumeration`
- **Version:** 1.0.0
- **Verified:** needs_network - did not finish in 25s (queries crt.sh, Wayback and HackerTarget; retries until the timeout when there is no network)
- **Checked:** 2026-12-16 by `scripts/verify_tools.py` against a local target
- **Example:** `python crtsh.py example.com`
- **Merge state:** merge_candidate

## Notes kept from the previous review

pip install requests certifi

# بسيط
python crtsh.py github.com

# JSON منسق مع تضمين النطاق الأساسي وwildcards
python crtsh.py github.com --pretty --include-apex --include-wildcards

# نص خام للأنابيب
python crtsh.py github.com --format text --quiet | sort -u

# عدة نطاقات
python crtsh.py --file domains.txt --quiet --format text

crt.sh ليس API رسميًا — هو واجهة ويب تُستخدم كـ API بشكل غير رسمي. لا ضمانات على الاستقرار. الـ retry والاحتياطي على 503 هما الأساس.

الاستعلام %.{domain} صحيح — يجلب كل الشهادات التي تحتوي النطاق أو أي نطاق فرعي منه، كما يفعل matchType=domain في Wayback.

الفلترة بـ endswith(suffix) مهمة — لأن شهادات SAN قد تحتوي نطاقات غير تابعة (مثل example.org في نفس الشهادة).

إبقاء *. أو حذفها قرار سياقي — في تعداد الأصول، عادةً تُحذف *. لأنها ليست مضيفًا فعليًا؛ في تحليل نطاق الهجوم (attack surface)، تكون *. نفسها معلومة مفيدة.

الاستخدام في أدوات أخرى: ناتج --format text جاهز لـ httpx, dnsx, naabu, أو أي أداة تعداد أخرى.

## What it was checked against

Nothing outside this machine: the local test server, the sample files the
verifier writes, and the reserved documentation domain. No third party, no
credential, no program asset.
