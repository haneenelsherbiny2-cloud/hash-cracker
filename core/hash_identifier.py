"""
core/hash_identifier.py
-----------------------
المسؤول: العضو الأول - Phase 1: Hash Identification & Structure Analysis

الهدف من هذا الـ Module:
    - استقبال قيمة Hash من المستخدم (أو من باقي الوحدات في المشروع).
    - التحقق من صحة شكلها (Validation): غير فارغة، Hexadecimal، طول منطقي.
    - تحديد قائمة بالخوارزميات المحتملة بناءً على الطول والصيغة
      (مثال: MD5 و NTLM لهما نفس الطول 32 حرف Hex، لذلك لا يجوز الجزم
      بنوع واحد فقط عند تطابق أكثر من خوارزمية).

ملاحظة أمنية/أخلاقية:
    هذا الـ Module الغرض منه تحديد "نوع" الهاش فقط لأغراض تعليمية
    ومراجعة أمنية مصرح بها (Authorized Security Auditing)، ولا يقوم
    بكسر أو فك تشفير أي قيمة. فك التشفير الفعلي مسؤولية العضو الثاني
    (Dictionary Attack) والعضو الثالث (Brute Force).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Dict, Pattern


# =============================================================================
# 1) تعريف الخوارزميات المدعومة وخصائصها
# =============================================================================

@dataclass(frozen=True)
class AlgorithmSpec:
    """يصف خوارزمية Hash واحدة: اسمها، طولها الثابت، والـ Regex الخاص بها."""
    name: str
    hex_length: int
    pattern: Pattern
    description: str = ""


# Hexadecimal فقط: أرقام 0-9 وحروف a-f أو A-F
_HEX_CHARS = r"[0-9a-fA-F]"

SUPPORTED_ALGORITHMS: Dict[str, AlgorithmSpec] = {
    "MD5": AlgorithmSpec(
        name="MD5",
        hex_length=32,
        pattern=re.compile(rf"^{_HEX_CHARS}{{32}}$"),
        description="128-bit, يُمثَّل بـ 32 حرف Hexadecimal.",
    ),
    "NTLM": AlgorithmSpec(
        name="NTLM",
        hex_length=32,
        pattern=re.compile(rf"^{_HEX_CHARS}{{32}}$"),
        description="128-bit مثل MD5 تمامًا من حيث الطول والصيغة (نفس الشكل الظاهري).",
    ),
    "SHA1": AlgorithmSpec(
        name="SHA1",
        hex_length=40,
        pattern=re.compile(rf"^{_HEX_CHARS}{{40}}$"),
        description="160-bit, يُمثَّل بـ 40 حرف Hexadecimal.",
    ),
    "SHA256": AlgorithmSpec(
        name="SHA256",
        hex_length=64,
        pattern=re.compile(rf"^{_HEX_CHARS}{{64}}$"),
        description="256-bit, يُمثَّل بـ 64 حرف Hexadecimal.",
    ),
    "SHA512": AlgorithmSpec(
        name="SHA512",
        hex_length=128,
        pattern=re.compile(rf"^{_HEX_CHARS}{{128}}$"),
        description="512-bit, يُمثَّل بـ 128 حرف Hexadecimal.",
    ),
}


# =============================================================================
# 2) نتيجة التحقق (Validation Result)
# =============================================================================

@dataclass
class ValidationResult:
    """نتيجة عملية validate_hash."""
    is_valid: bool
    cleaned_value: str = ""
    error: str = ""


@dataclass
class IdentificationResult:
    """نتيجة عملية identify_hash."""
    is_valid: bool
    possible_algorithms: List[str] = field(default_factory=list)
    error: str = ""

    @property
    def is_ambiguous(self) -> bool:
        """True إذا كان هناك أكثر من خوارزمية محتملة (مثل MD5 و NTLM)."""
        return len(self.possible_algorithms) > 1


# =============================================================================
# 3) الوظائف الأساسية المطلوبة من العضو الأول
# =============================================================================

def get_supported_algorithms() -> List[str]:
    """
    ترجع قائمة بأسماء الخوارزميات المدعومة حاليًا في المشروع.

    Returns:
        List[str]: مثل ["MD5", "NTLM", "SHA1", "SHA256", "SHA512"]
    """
    return list(SUPPORTED_ALGORITHMS.keys())


def validate_hash(hash_value: str) -> ValidationResult:
    """
    يتحقق من أن قيمة الـ Hash صالحة شكليًا (قبل تحديد نوعها):
        1. غير فارغة (وليست مسافات فقط).
        2. من نوع str.
        3. تتكون فقط من رموز Hexadecimal (0-9, a-f, A-F) بعد إزالة المسافات.
        4. طولها يطابق واحدة على الأقل من الخوارزميات المدعومة.

    Args:
        hash_value: القيمة المدخلة من المستخدم.

    Returns:
        ValidationResult: يحتوي على is_valid و cleaned_value و error.
    """
    # التحقق من النوع
    if not isinstance(hash_value, str):
        return ValidationResult(
            is_valid=False,
            error="قيمة الإدخال يجب أن تكون نصًا (string)."
        )

    cleaned = hash_value.strip()

    # التحقق من أن القيمة غير فارغة
    if cleaned == "":
        return ValidationResult(
            is_valid=False,
            error="قيمة الـ Hash فارغة. الرجاء إدخال قيمة صحيحة."
        )

    # التحقق من أن جميع الرموز Hexadecimal فقط
    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        return ValidationResult(
            is_valid=False,
            cleaned_value=cleaned,
            error=(
                "القيمة تحتوي على رموز غير مسموح بها. "
                "يجب أن تتكون قيمة الـ Hash من أرقام (0-9) وحروف (a-f/A-F) فقط."
            )
        )

    # التحقق من أن الطول يطابق إحدى الخوارزميات المدعومة
    valid_lengths = {spec.hex_length for spec in SUPPORTED_ALGORITHMS.values()}
    if len(cleaned) not in valid_lengths:
        return ValidationResult(
            is_valid=False,
            cleaned_value=cleaned,
            error=(
                f"طول القيمة ({len(cleaned)} حرف) لا يطابق أي خوارزمية مدعومة. "
                f"الأطوال المقبولة حاليًا: {sorted(valid_lengths)}."
            )
        )

    return ValidationResult(is_valid=True, cleaned_value=cleaned)


def identify_hash(hash_value: str) -> IdentificationResult:
    """
    يتحقق من صحة الـ Hash ثم يرجع قائمة بكل الخوارزميات المحتملة.

    مهم جدًا: لا يجوز الجزم بخوارزمية واحدة عند تساوي الطول بين أكثر من
    نوع (مثل MD5 و NTLM، كلاهما 32 حرف Hex). لذلك الدالة ترجع *قائمة*
    احتمالات، ومن يستخدمها (مثل واجهة CLI/Flask) يمكنه السؤال عن اختيار
    المستخدم عند وجود أكثر من احتمال واحد (انظر resolve_algorithm_choice).

    Args:
        hash_value: القيمة المدخلة من المستخدم.

    Returns:
        IdentificationResult: يحتوي على is_valid و possible_algorithms و error.
    """
    validation = validate_hash(hash_value)
    if not validation.is_valid:
        return IdentificationResult(is_valid=False, error=validation.error)

    cleaned = validation.cleaned_value
    matches = [
        spec.name
        for spec in SUPPORTED_ALGORITHMS.values()
        if spec.pattern.fullmatch(cleaned)
    ]

    if not matches:
        # حالة نظرية: الطول مطابق لكن الـ Regex لم يطابق (أمان إضافي)
        return IdentificationResult(
            is_valid=False,
            error="تعذر تحديد خوارزمية مطابقة لهذه القيمة."
        )

    return IdentificationResult(is_valid=True, possible_algorithms=matches)


def resolve_algorithm_choice(identification: IdentificationResult, chosen: str) -> ValidationResult:
    """
    تُستخدم عندما تكون النتيجة Ambiguous (أكثر من احتمال، مثل MD5/NTLM)
    ويختار المستخدم خوارزمية محددة من بين القائمة المعروضة له.

    Args:
        identification: نتيجة identify_hash السابقة.
        chosen: اسم الخوارزمية التي اختارها المستخدم (مثل "MD5").

    Returns:
        ValidationResult: is_valid=True إذا كان الاختيار ضمن القائمة
        المحتملة ومدعومًا، وإلا is_valid=False مع رسالة خطأ واضحة.
    """
    chosen_normalized = chosen.strip().upper()

    if chosen_normalized not in get_supported_algorithms():
        return ValidationResult(
            is_valid=False,
            error=f"الخوارزمية '{chosen}' غير مدعومة في المشروع حاليًا."
        )

    if chosen_normalized not in identification.possible_algorithms:
        return ValidationResult(
            is_valid=False,
            error=(
                f"الخوارزمية '{chosen_normalized}' لا تطابق طول/صيغة القيمة المدخلة. "
                f"الاحتمالات المتاحة لهذه القيمة هي: {identification.possible_algorithms}"
            )
        )

    return ValidationResult(is_valid=True, cleaned_value=chosen_normalized)


# =============================================================================
# 4) تشغيل تجريبي سريع (للتجربة اليدوية عبر: python core/hash_identifier.py)
# =============================================================================

if __name__ == "__main__":
    samples = [
        "",
        "   ",
        "not-a-hash!!",
        "5f4dcc3b5aa765d61d8327deb882cf99",  # 32 hex -> MD5 أو NTLM
        "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",  # 40 hex -> SHA1
        "a" * 64,   # SHA256
        "a" * 128,  # SHA512
    ]

    print("خوارزميات مدعومة:", get_supported_algorithms())
    print("-" * 60)

    for s in samples:
        result = identify_hash(s)
        label = repr(s) if len(s) <= 20 else f"{s[:20]}... (len={len(s)})"
        if result.is_valid:
            print(f"{label:30} -> محتملة: {result.possible_algorithms}")
        else:
            print(f"{label:30} -> خطأ: {result.error}")
