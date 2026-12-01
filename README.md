# العضو الأول — Hash Identification & Validation

جزء من مشروع التخرج **Hash Cracker 03** (DEPI) — Phase 1.

## ⚠️ ملاحظة أخلاقية
هذا الـ Module يقوم فقط **بتحديد نوع** قيمة الـ Hash المحتملة، ولا يقوم
بأي عملية كسر أو فك تشفير. يجب استخدام المشروع بالكامل فقط على بيانات
تجريبية أو بيانات لديكم تصريح رسمي بفحصها.

## الملفات
```
hash_cracker_member1/
├── core/
│   ├── __init__.py
│   └── hash_identifier.py     # الـ Module الرئيسي
├── tests/
│   ├── __init__.py
│   └── test_hash_identifier.py # اختبارات الوحدة (20 اختبار)
└── README.md
```

## الخوارزميات المدعومة حاليًا
| الخوارزمية | الطول (Hex) | ملاحظة |
|---|---|---|
| MD5   | 32 حرف  | نفس طول NTLM تمامًا |
| NTLM  | 32 حرف  | نفس طول MD5 تمامًا |
| SHA1  | 40 حرف  | فريد الطول |
| SHA256| 64 حرف  | فريد الطول |
| SHA512| 128 حرف | فريد الطول |

> لهذا السبب، عند إدخال قيمة طولها 32 حرفًا، الدالة **لا تجزم** بأنها MD5
> فقط، بل ترجع `["MD5", "NTLM"]` كاحتمالين، ويُترك للمستخدم (عبر واجهة
> CLI/Flask التي سيبنيها العضو الرابع) اختيار الخوارزمية الصحيحة.

## الوظائف المتاحة (API)

### `get_supported_algorithms() -> List[str]`
ترجع قائمة بأسماء كل الخوارزميات المدعومة.

```python
from core.hash_identifier import get_supported_algorithms
get_supported_algorithms()
# ['MD5', 'NTLM', 'SHA1', 'SHA256', 'SHA512']
```

### `validate_hash(hash_value: str) -> ValidationResult`
يتحقق من شكل القيمة فقط (قبل تحديد نوعها): غير فارغة، Hexadecimal، طول مقبول.

```python
from core.hash_identifier import validate_hash

result = validate_hash("5f4dcc3b5aa765d61d8327deb882cf99")
result.is_valid       # True
result.cleaned_value  # "5f4dcc3b5aa765d61d8327deb882cf99"

result2 = validate_hash("")
result2.is_valid  # False
result2.error     # "قيمة الـ Hash فارغة. الرجاء إدخال قيمة صحيحة."
```

### `identify_hash(hash_value: str) -> IdentificationResult`
الدالة الأساسية: تتحقق من الصحة ثم ترجع **قائمة الخوارزميات المحتملة**.

```python
from core.hash_identifier import identify_hash

result = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
result.is_valid              # True
result.possible_algorithms   # ['MD5', 'NTLM']
result.is_ambiguous          # True -> يجب سؤال المستخدم

result = identify_hash("a" * 64)
result.possible_algorithms   # ['SHA256']
result.is_ambiguous          # False
```

### `resolve_algorithm_choice(identification, chosen) -> ValidationResult`
تُستخدم عند وجود أكثر من احتمال (مثل MD5/NTLM)؛ تتحقق أن اختيار
المستخدم منطقي ومدعوم.

```python
from core.hash_identifier import identify_hash, resolve_algorithm_choice

identification = identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
choice = resolve_algorithm_choice(identification, "NTLM")
choice.is_valid       # True
choice.cleaned_value  # "NTLM"

bad_choice = resolve_algorithm_choice(identification, "SHA256")
bad_choice.is_valid  # False (SHA256 غير متوافق مع طول القيمة المدخلة)
```

## طريقة التشغيل

### 1) تجربة سريعة من الطرفية
```bash
python core/hash_identifier.py
```
سيعرض نتائج تجريبية على عدة قيم (صحيحة وخاطئة).

### 2) تشغيل الاختبارات
```bash
python -m unittest discover -s tests -v
```
أو عبر pytest:
```bash
pytest tests/ -v
```
النتيجة الحالية: **20/20 اختبار ناجح** ✅، وتغطي:
- قيم صحيحة لكل خوارزمية (MD5/NTLM, SHA1, SHA256, SHA512)
- الحالة الملتبسة (MD5 و NTLM بنفس الطول)
- مدخلات فارغة / مسافات فقط
- رموز غير Hexadecimal
- أطوال غير مدعومة
- اختيار المستخدم لخوارزمية من قائمة الاحتمالات (صحيح/خاطئ)

## كيفية دمج هذا الجزء مع بقية الفريق
- **العضو الثاني (Dictionary Attack):** يستدعي `identify_hash()` أولاً
  للحصول على نوع الخوارزمية قبل بدء المقارنة بالقاموس.
- **العضو الثالث (Brute Force):** نفس الفكرة، يحتاج اسم الخوارزمية
  المؤكد (بعد `resolve_algorithm_choice` إن لزم) لإنشاء الـ Hash ومقارنته.
- **العضو الرابع (CLI/Flask):** هو من يعرض للمستخدم قائمة
  `possible_algorithms` عند `is_ambiguous=True` ويطلب منه الاختيار،
  ثم يمرر الاختيار لـ `resolve_algorithm_choice`.
- **العضو الخامس (SQLite/Logging):** يمكنه تسجيل نتيجة
  `identify_hash` (القيمة، الخوارزميات المحتملة، الوقت) في جدول Audit Log.

## التوسع المستقبلي (اختياري)
يمكن إضافة خوارزميات أخرى بسهولة عبر إضافة سطر جديد في
`SUPPORTED_ALGORITHMS` داخل `hash_identifier.py` دون تعديل باقي الكود،
لأن كل الدوال تعتمد على هذا القاموس المركزي.
