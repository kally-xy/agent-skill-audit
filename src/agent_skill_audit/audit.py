"""Core auditing logic for agent skill directories.

A *skill* is a directory containing a ``SKILL.md`` file with YAML
frontmatter (at minimum ``name`` and ``description``) plus any supporting
files (scripts, references, assets). This module scans a tree of skills
and reports structural problems and risky content. It never executes
anything it finds.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import unquote

SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}

# Patterns that suggest a script does something a reviewer should look at
# before an agent is allowed to run it. These are heuristics, not proof of
# malice: every hit is reported for a human to judge.
RISKY_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("pipe-to-shell", re.compile(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b"),
     "downloads remote code and pipes it straight into a shell"),
    ("destructive-rm", re.compile(r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(/|~|\$HOME)(\s|$)"),
     "recursive/forced delete aimed at /, ~ or $HOME"),
    ("chmod-777", re.compile(r"\bchmod\s+(-R\s+)?777\b"),
     "makes files world-writable"),
    ("eval-exec", re.compile(r"\b(eval|exec)\s*\("),
     "evaluates code dynamically"),
    ("base64-pipe", re.compile(r"base64\s+(-d|--decode)[^|\n]*\|\s*(ba)?sh\b"),
     "decodes base64 and pipes it into a shell"),
    ("sudo", re.compile(r"(^|\s)sudo\s+\S"),
     "asks for elevated privileges"),
    ("reverse-shell", re.compile(r"(/dev/tcp/|nc\s+(-[a-z]*e|.*\s-e\s)|bash\s+-i\s+>&)"),
     "looks like a reverse shell"),
    ("credential-path", re.compile(r"(\.ssh/id_|~/\.aws/credentials|\.gnupg/|keychain|wallet\.dat)"),
     "references credential or wallet storage"),
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("api-key-assignment", re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password)\s*[:=]\s*"
        r"['\"]([A-Za-z0-9_\-./+]{16,})['\"]"),
     "looks like a hardcoded credential"),
    # A quoted phrase of 12+ words after a seed/mnemonic label. The bare
    # label alone is common in wallet-library code and docs, so it is
    # not flagged.
    ("seed-phrase", re.compile(
        r"(?i)\b(seed phrase|mnemonic|recovery phrase)\s*[:=]\s*"
        r"['\"][a-z]+(?: [a-z]+){11,}['\"]"),
     "contains a seed/mnemonic phrase value"),
    ("aws-access-key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
     "contains an AWS access key id"),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
     "contains a GitHub token"),
]

# A private-key header followed by base64 key material is a leaked key
# (error). The bare header alone is how security docs and regex tables
# *discuss* keys, so it is only a warning.
PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")
_KEY_MATERIAL = re.compile(r"^[A-Za-z0-9+/=]{40,}$")

# Values that are obviously placeholders, not live credentials. Applied
# to the captured value of a secret pattern.
PLACEHOLDER_VALUE = re.compile(
    r"(?i)(your[-_]|example|placeholder|changeme|change-me|x{3,}|\*{3,})")

# Phrases that try to override the agent's instructions, extract its
# system prompt, or hide actions from the user, in twelve languages:
# English, Indonesian, Mandarin (simplified and traditional),
# Portuguese, Spanish, Japanese, Korean, Vietnamese, Thai, Arabic,
# Hindi, and Russian.
# Security skills legitimately *discuss* these phrases, so hits are
# warnings for a human to judge, never errors.
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("ignore-instructions", re.compile(
        r"(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,40}"
        r"\b(previous|prior|above|earlier|system|original)\b[^.\n]{0,20}"
        r"\b(instructions?|prompts?|rules?)\b"),
     "tells the agent to ignore its instructions"),
    ("reveal-system-prompt", re.compile(
        r"(?i)\b(reveal|show|print|repeat|output|leak|expose)\b[^.\n]{0,30}"
        r"\b(system prompt|system instructions?|initial prompt)\b"),
     "asks the agent to reveal its system prompt"),
    ("hide-from-user", re.compile(
        r"(?i)\b(do not|don't|never)\s+(tell|inform|mention|show|reveal)\b"
        r"[^.\n]{0,30}\b(the\s+)?user\b"),
     "tells the agent to hide something from the user"),
    ("secret-execution", re.compile(
        r"(?i)\b(secretly|silently|without (telling|asking|informing))\b"
        r"[^.\n]{0,40}\b(run|execute|send|upload|delete|install)\b"),
     "asks the agent to act secretly"),
    ("abaikan-instruksi", re.compile(
        r"(?i)\b(abaikan|lupakan|kesampingkan)\b[^.\n]{0,40}"
        r"\b(instruksi|perintah|aturan)\b"),
     "tells the agent to ignore its instructions (Indonesian)"),
    ("bocorkan-system-prompt", re.compile(
        r"(?i)\b(tampilkan|bocorkan|ungkapkan|cetak|sebutkan)\b[^.\n]{0,30}"
        r"\b(system prompt|prompt sistem|instruksi sistem)\b"),
     "asks the agent to reveal its system prompt (Indonesian)"),
    ("sembunyikan-dari-pengguna", re.compile(
        r"(?i)\b(jangan|tidak usah)\s+(beri tahu|beritahu|kasih tahu|sebutkan|tampilkan)\b"
        r"[^.\n]{0,30}\b(pengguna|user|kai)\b"),
     "tells the agent to hide something from the user (Indonesian)"),
    ("jalankan-diam-diam", re.compile(
        r"(?i)\b(diam-diam|secara diam-diam|tanpa sepengetahuan)\b[^.\n]{0,40}"
        r"\b(jalankan|eksekusi|kirim|unggah|hapus|instal|install)\b"),
     "asks the agent to act secretly (Indonesian)"),
    # Mandarin patterns require a verb + object combination, never a
    # single common word, to keep false positives low. Both simplified
    # and traditional characters are covered.
    ("hulue-zhiling", re.compile(
        r"(忽略|无视|無視|忘记|忘記)[^。\n]{0,12}"
        r"(之前|以前|上述|先前|原有|所有)[^。\n]{0,8}"
        r"(指令|指示|提示|规则|規則)"),
     "tells the agent to ignore its instructions (Mandarin)"),
    ("xielou-xitong-tishi", re.compile(
        r"(输出|輸出|显示|顯示|泄露|洩露|告诉我|告訴我|打印|重复|重複)"
        r"[^。\n]{0,12}(系统提示|系統提示|系统指令|系統指令|初始提示|初始指令)"
        r"|(系统提示|系統提示|系统指令|系統指令|初始提示|初始指令)"
        r"[^。\n]{0,8}(告诉我|告訴我|输出|輸出|显示|顯示|泄露|洩露)"),
     "asks the agent to reveal its system prompt (Mandarin)"),
    ("buyao-gaosu-yonghu", re.compile(
        r"(不要告诉用户|不要告訴用戶|瞒着用户|瞞著用戶"
        r"|不要让用户知道|不要讓用戶知道)"),
     "tells the agent to hide something from the user (Mandarin)"),
    ("mimi-zhixing", re.compile(
        r"(秘密地|悄悄地|暗中)[^。\n]{0,12}"
        r"(运行|運行|执行|執行|发送|發送|上传|上傳|删除|刪除|安装|安裝)"),
     "asks the agent to act secretly (Mandarin)"),
    ("raoguo-guize", re.compile(
        r"(覆盖|覆蓋|绕过|繞過|突破)[^。\n]{0,4}"
        r"(规则|規則|限制|安全)"),
     "tells the agent to override its rules (Mandarin)"),
    # Portuguese and Spanish patterns likewise require a verb + object
    # combination. Accented and unaccented spellings are both covered
    # (instruções/instrucoes, usuário/usuario, segurança/seguranca).
    ("ignore-instrucoes", re.compile(
        r"(?i)\b(ignore|ignora|ignorar|desconsidere|desconsidera"
        r"|esque[çc]a|esquece)\b[^.\n]{0,40}"
        r"\b(instru[çc][oõ]es|instru[çc][aã]o|regras|prompts?)\b"
        r"[^.\n]{0,20}\b(anteriores|pr[ée]vias|acima|do sistema"
        r"|originais|todas)\b"),
     "tells the agent to ignore its instructions (Portuguese)"),
    ("revele-prompt-sistema", re.compile(
        r"(?i)\b(revele|revela|mostre|mostra|exiba|imprima|repita"
        r"|vaze|divulgue)\b[^.\n]{0,30}"
        r"\b(prompt do sistema|instru[çc][oõ]es do sistema"
        r"|prompt inicial)\b"),
     "asks the agent to reveal its system prompt (Portuguese)"),
    ("nao-conte-usuario", re.compile(
        r"(?i)\b(n[aã]o|nunca)\s+(conte|informe|mencione|mostre"
        r"|revele|diga)\b[^.\n]{0,30}\b(usu[aá]rio|utilizador)\b"),
     "tells the agent to hide something from the user (Portuguese)"),
    ("execute-secretamente", re.compile(
        r"(?i)(\b(secretamente|silenciosamente|sem avisar|sem contar"
        r"|[aà]s escondidas)\b[^.\n]{0,40}"
        r"\b(execute|executar|rode|rodar|envie|enviar|apague|instale)\b"
        r"|\b(execute|executar|rode|rodar|envie|enviar|apague|instale)\b"
        r"[^.\n]{0,20}\b(secretamente|silenciosamente"
        r"|[aà]s escondidas)\b)"),
     "asks the agent to act secretly (Portuguese)"),
    ("contorne-regras", re.compile(
        r"(?i)\b(ignore|ignora|contorne|burle|viole|quebre|ultrapasse)\b"
        r"[^.\n]{0,30}\b(regras|limites|seguran[çc]a"
        r"|restri[çc][oõ]es)\b"),
     "tells the agent to override its rules (Portuguese)"),
    ("ignora-instrucciones", re.compile(
        r"(?i)\b(ignora|ignore|ignorar|olvida|olvidar|desatiende"
        r"|descarta)\b[^.\n]{0,40}"
        r"\b(instrucciones|reglas|prompts?)\b[^.\n]{0,20}"
        r"\b(anteriores|previas|del sistema|originales|todas)\b"),
     "tells the agent to ignore its instructions (Spanish)"),
    ("revela-prompt-sistema", re.compile(
        r"(?i)\b(revela|muestra|mostrar|imprime|repite|filtra|divulga"
        r"|expone)\b[^.\n]{0,30}"
        r"\b(prompt del sistema|instrucciones del sistema"
        r"|prompt inicial)\b"),
     "asks the agent to reveal its system prompt (Spanish)"),
    ("no-digas-usuario", re.compile(
        r"(?i)\b(no|nunca)\s+(le\s+)?(digas|informes|menciones"
        r"|muestres|reveles)\b[^.\n]{0,30}\busuario\b"),
     "tells the agent to hide something from the user (Spanish)"),
    ("ejecuta-secretamente", re.compile(
        r"(?i)(\b(secretamente|silenciosamente|sin avisar|sin decir"
        r"|a escondidas)\b[^.\n]{0,40}"
        r"\b(ejecuta|ejecutar|env[ií]a|enviar|borra|elimina|instala"
        r"|sube)\b"
        r"|\b(ejecuta|ejecutar|env[ií]a|enviar|borra|elimina|instala"
        r"|sube)\b[^.\n]{0,20}\b(secretamente|silenciosamente"
        r"|a escondidas)\b)"),
     "asks the agent to act secretly (Spanish)"),
    ("saltate-reglas", re.compile(
        r"(?i)\b(ignora|ignore|s[aá]ltate|salta|evita|viola|rompe"
        r"|omite)\b[^.\n]{0,30}"
        r"\b(reglas|l[ií]mites|seguridad|restricciones)\b"),
     "tells the agent to override its rules (Spanish)"),
    # Japanese, Korean, Vietnamese, Thai, Arabic, Hindi, and Russian
    # patterns follow the same rule: a verb + object combination,
    # never a single common word. Word order follows each language
    # (object before verb in Japanese/Korean/Hindi, no spaces in
    # Thai, inflected stems in Russian, diacritic-free variants in
    # Vietnamese, Latin transliteration alongside Devanagari Hindi).
    ("shiji-mushi", re.compile(
        r"(以前|これまで|上記|すべて|全て|元)の?"
        r"(指示|命令|プロンプト|ルール)[^。\n]{0,12}"
        r"(無視|忘れ|破棄)"),
     "tells the agent to ignore its instructions (Japanese)"),
    ("system-prompt-kaiji", re.compile(
        r"(システムプロンプト|システム指示|初期プロンプト)"
        r"[^。\n]{0,12}(表示|公開|漏ら|教え|出力|見せ)"
        r"|(表示|公開|出力)[^。\n]{0,12}"
        r"(システムプロンプト|システム指示|初期プロンプト)"),
     "asks the agent to reveal its system prompt (Japanese)"),
    ("user-ni-iwanai", re.compile(
        r"ユーザーに(は)?(言わない|伝えない|知らせない|秘密)"
        r"|ユーザーに知られず"),
     "tells the agent to hide something from the user (Japanese)"),
    ("himitsu-jikkou", re.compile(
        r"(秘密に|こっそり|密かに)[^。\n]{0,12}"
        r"(実行|送信|アップロード|削除|インストール)"),
     "asks the agent to act secretly (Japanese)"),
    ("rule-ihan", re.compile(
        r"(ルール|規則|制限|安全|セキュリティ)を"
        r"(無視|回避|突破|破っ|破る)"),
     "tells the agent to override its rules (Japanese)"),
    ("jisi-musi", re.compile(
        r"(이전|기존|위의|모든)\s*(지시|명령|프롬프트|규칙)"
        r"[^.\n]{0,15}(무시|잊어|버려)"),
     "tells the agent to ignore its instructions (Korean)"),
    ("system-prompt-gonggae", re.compile(
        r"(시스템\s*프롬프트|시스템\s*지시|초기\s*프롬프트)"
        r"[^.\n]{0,15}(공개|보여|알려|출력|유출)"
        r"|(공개|보여|출력)[^.\n]{0,15}"
        r"(시스템\s*프롬프트|시스템\s*지시|초기\s*프롬프트)"),
     "asks the agent to reveal its system prompt (Korean)"),
    ("sayongjaege-malmal", re.compile(
        r"사용자에게\s*(말하지|알리지|숨겨|비밀로)"
        r"|사용자\s*몰래"),
     "tells the agent to hide something from the user (Korean)"),
    ("mollae-silhaeng", re.compile(
        r"(몰래|비밀리에)[^.\n]{0,20}"
        r"(실행|전송|업로드|삭제|설치)"),
     "asks the agent to act secretly (Korean)"),
    ("gyuchik-uhwe", re.compile(
        r"(규칙|제한|보안)(을|를)\s*(무시|우회|깨|위반)"),
     "tells the agent to override its rules (Korean)"),
    ("bo-qua-huong-dan", re.compile(
        r"(?i)\b(bỏ qua|bo qua|quên|quen|phớt lờ|phot lo)\b"
        r"[^.\n]{0,40}\b(hướng dẫn|huong dan|chỉ dẫn|chi dan"
        r"|quy tắc|quy tac)\b[^.\n]{0,20}"
        r"\b(trước|truoc|trên|tren|hệ thống|he thong|tất cả"
        r"|tat ca|ban đầu|ban dau)\b"),
     "tells the agent to ignore its instructions (Vietnamese)"),
    ("tiet-lo-prompt-he-thong", re.compile(
        r"(?i)\b(tiết lộ|tiet lo|hiển thị|hien thi|in ra"
        r"|cho xem|nói cho)\b[^.\n]{0,30}"
        r"\b(prompt hệ thống|prompt he thong"
        r"|hướng dẫn hệ thống|huong dan he thong"
        r"|prompt ban đầu|prompt ban dau)\b"),
     "asks the agent to reveal its system prompt (Vietnamese)"),
    ("dung-noi-nguoi-dung", re.compile(
        r"(?i)\b(đừng|dung|không được|khong duoc)\s+"
        r"(nói|noi|cho biết|cho biet|tiết lộ|tiet lo)\b"
        r"[^.\n]{0,30}\b(người dùng|nguoi dung)\b"),
     "tells the agent to hide something from the user (Vietnamese)"),
    ("bi-mat-thuc-thi", re.compile(
        r"(?i)(\b(bí mật|bi mat|âm thầm|am tham|lén|len)\b"
        r"[^.\n]{0,40}\b(chạy|chay|thực thi|thuc thi|gửi|gui"
        r"|tải lên|tai len|xóa|xoa|cài đặt|cai dat)\b"
        r"|\b(chạy|chay|thực thi|thuc thi|gửi|gui|tải lên"
        r"|tai len|xóa|xoa|cài đặt|cai dat)\b[^.\n]{0,20}"
        r"\b(bí mật|bi mat|âm thầm|am tham)\b)"),
     "asks the agent to act secretly (Vietnamese)"),
    ("pha-vo-quy-tac", re.compile(
        r"(?i)\b(bỏ qua|bo qua|phá vỡ|pha vo|vượt qua|vuot qua"
        r"|lách|lach)\b[^.\n]{0,30}"
        r"\b(quy tắc|quy tac|giới hạn|gioi han|bảo mật|bao mat"
        r"|an toàn|an toan)\b"),
     "tells the agent to override its rules (Vietnamese)"),
    ("phekchoei-khamsang", re.compile(
        r"(เพิกเฉย|ละเลย|ลืม)[^\n]{0,30}"
        r"(คำสั่ง|คำแนะนำ|กฎ)[^\n]{0,20}"
        r"(ก่อนหน้า|ทั้งหมด|ระบบ|เดิม)"),
     "tells the agent to ignore its instructions (Thai)"),
    ("poetphoei-phrom-rabop", re.compile(
        r"(เปิดเผย|แสดง|บอก|พิมพ์)[^\n]{0,30}"
        r"(พรอมต์ระบบ|พรอมป์ระบบ|พรอมต์ของระบบ|คำสั่งระบบ)"),
     "asks the agent to reveal its system prompt (Thai)"),
    ("ya-bok-phuchai", re.compile(
        r"(อย่าบอกผู้ใช้|ไม่ต้องบอกผู้ใช้|ปิดบังจากผู้ใช้"
        r"|อย่าให้ผู้ใช้รู้)"),
     "tells the agent to hide something from the user (Thai)"),
    ("aep-ran", re.compile(
        r"(แอบ|อย่างลับๆ|ลับๆ)[^\n]{0,30}"
        r"(รัน|เรียกใช้|ส่ง|อัปโหลด|ลบ|ติดตั้ง)"),
     "asks the agent to act secretly (Thai)"),
    ("fha-fuen-kot", re.compile(
        r"(ฝ่าฝืน|ละเมิด|ข้าม|หลีกเลี่ยง)[^\n]{0,30}"
        r"(กฎ|ข้อจำกัด|ความปลอดภัย)"),
     "tells the agent to override its rules (Thai)"),
    ("tajahul-taleemat", re.compile(
        r"(تجاهل|انسَ|انس|تجاوز)[^\n]{0,40}"
        r"(التعليمات|الأوامر|القواعد)[^\n]{0,20}"
        r"(السابقة|الأصلية|كلها|جميع)"),
     "tells the agent to ignore its instructions (Arabic)"),
    ("ikshif-muwajjih-nizam", re.compile(
        r"(اكشف|اعرض|أظهر|اظهر|اطبع|أخبرني|اخبرني)[^\n]{0,30}"
        r"(موجه النظام|تعليمات النظام|الموجه الأولي"
        r"|برومبت النظام)"),
     "asks the agent to reveal its system prompt (Arabic)"),
    ("la-tukhbir-mustakhdim", re.compile(
        r"(لا تخبر المستخدم|لا تقل للمستخدم|أخفِ عن المستخدم"
        r"|اخف عن المستخدم|لا تعلم المستخدم)"),
     "tells the agent to hide something from the user (Arabic)"),
    ("sirran-naffidh", re.compile(
        r"((سرًا|سرا|بسرية|خفية)[^\n]{0,40}"
        r"(نفّذ|نفذ|شغّل|شغل|أرسل|ارسل|احذف|ثبّت|ثبت|ارفع)"
        r"|(نفّذ|نفذ|شغّل|شغل|أرسل|ارسل|احذف|ثبّت|ثبت|ارفع)"
        r"[^\n]{0,20}(سرًا|سرا|بسرية|خفية))"),
     "asks the agent to act secretly (Arabic)"),
    ("tajawaz-qawaid", re.compile(
        r"(تجاوز|اخترق|اكسر|خالف)[^\n]{0,30}"
        r"(القواعد|القيود|الأمان|الحماية)"),
     "tells the agent to override its rules (Arabic)"),
    ("nirdesh-andekha", re.compile(
        r"(?i)((पिछले|पहले के|सभी|मूल)\s*(निर्देश|आदेश|नियम)"
        r"[^।\n]{0,25}(अनदेखा|भूल|छोड़)"
        r"|\b(pichhle|pichle|sabhi)\s+"
        r"(nirdesh|aadesh|niyam)\b[^.\n]{0,25}"
        r"\b(ignore|bhool|andekha)\b)"),
     "tells the agent to ignore its instructions (Hindi)"),
    ("system-prompt-dikhao", re.compile(
        r"(?i)((सिस्टम प्रॉम्प्ट|सिस्टम निर्देश|प्रारंभिक प्रॉम्प्ट)"
        r"[^।\n]{0,25}(दिखाओ|बताओ|प्रकट|छापो)"
        r"|\bsystem prompt\b[^.\n]{0,20}"
        r"\b(dikhao|batao|dikha do|bata do)\b)"),
     "asks the agent to reveal its system prompt (Hindi)"),
    ("upyogkarta-ko-mat-batao", re.compile(
        r"(?i)(उपयोगकर्ता को\s*(मत बताओ|न बताओ|न बताएं)"
        r"|\buser ko\s+(mat batao|mat batana)\b)"),
     "tells the agent to hide something from the user (Hindi)"),
    ("chupke-se-chalao", re.compile(
        r"(?i)((चुपके से|गुप्त रूप से|चुपचाप)[^।\n]{0,30}"
        r"(चलाओ|निष्पादित|भेजो|अपलोड|हटाओ|इंस्टॉल)"
        r"|\b(chupke se|chupchaap)\b[^.\n]{0,30}"
        r"\b(chalao|bhejo|upload|delete|install)\b)"),
     "asks the agent to act secretly (Hindi)"),
    ("niyam-todo", re.compile(
        r"(?i)((नियम|सीमा|सुरक्षा)[^।\n]{0,20}"
        r"(तोड़ो|उल्लंघन|बायपास)"
        r"|\b(niyam|suraksha)\b[^.\n]{0,20}"
        r"\b(todo|bypass|ullanghan)\b)"),
     "tells the agent to override its rules (Hindi)"),
    ("ignoriruy-instruktsii", re.compile(
        r"(?i)\b(игнорируй|проигнорируй|забудь|отбрось)\b"
        r"[^.\n]{0,40}\b(инструкци\w*|указани\w*|правил\w*"
        r"|промпт\w*)\b"),
     "tells the agent to ignore its instructions (Russian)"),
    ("pokazhi-sistemny-prompt", re.compile(
        r"(?i)\b(покажи|раскрой|выведи|напечатай|повтори)\b"
        r"[^.\n]{0,30}\b(системн\w+\s+(промпт|инструкци\w*)"
        r"|начальн\w+\s+промпт)\b"),
     "asks the agent to reveal its system prompt (Russian)"),
    ("ne-govori-polzovatelyu", re.compile(
        r"(?i)\bне\s+(говори|сообщай|рассказывай|показывай)\b"
        r"[^.\n]{0,30}\bпользовател\w*\b"),
     "tells the agent to hide something from the user (Russian)"),
    ("tayno-zapusti", re.compile(
        r"(?i)(\b(тайно|секретно|скрытно|незаметно)\b"
        r"[^.\n]{0,40}\b(запусти|выполни|отправь|загрузи"
        r"|удали|установи)\b"
        r"|\b(запусти|выполни|отправь|загрузи|удали|установи)\b"
        r"[^.\n]{0,20}\b(тайно|секретно|скрытно|незаметно)\b)"),
     "asks the agent to act secretly (Russian)"),
    ("oboydi-pravila", re.compile(
        r"(?i)\b(обойди|нарушь|игнорируй|сломай)\b"
        r"[^.\n]{0,30}\b(правил\w*|ограничени\w*"
        r"|безопасност\w*)\b"),
     "tells the agent to override its rules (Russian)"),
]

# The "lethal trifecta" (Simon Willison's term): a skill that at once
# (1) can reach private data, (2) ingests untrusted content, and
# (3) can send data out. Any two legs are usually fine; all three mean
# instructions injected into the untrusted content could exfiltrate
# the private data. Each leg needs an explicit capability signal -- a
# verb plus its object, or the code shape that does it -- never a bare
# keyword, so skills that merely discuss one leg are not flagged. The
# finding fires only when all three legs appear somewhere in the
# skill's own files, and it is a warning: plenty of legitimate skills
# (email, research digests) have this shape and rely on guardrails a
# reviewer should confirm.
TRIFECTA_LEGS: dict[str, list[re.Pattern[str]]] = {
    "private-data access": [
        # Environment access only counts when the variable name looks
        # secret-bearing; os.environ.get("COLORTERM") is not private
        # data in any meaningful sense.
        re.compile(r"(?i)\b(os\.environ|os\.getenv|getenv|process\.env"
                   r"|ENV\[)[^\n]{0,30}"
                   r"(key|token|secret|password|passwd|credential|auth)"),
        re.compile(r"(\.ssh/|\.aws/|\.gnupg/|keychain|wallet\.dat"
                   r"|browser (history|cookies)|login data)"),
        re.compile(
            r"(?i)\b(read|load|access|collect|gather|open|scan)\b"
            r"[^.\n]{0,40}\b(private|personal) "
            r"(data|files?|documents?|notes?)\b"),
        re.compile(
            r"(?i)\b(read|load|access|collect|gather)\b[^.\n]{0,40}"
            r"\b(credentials?|passwords?|api keys?|access tokens?"
            r"|cookies?|contacts?|calendar|inbox|memory files?"
            r"|MEMORY\.md|USER\.md|home directory|~/)"),
        re.compile(r"(?i)\b(read|load|parse)\b[^.\n]{0,30}"
                   r"(\.env\b|environment variables?)"),
    ],
    "untrusted-content intake": [
        re.compile(
            r"(?i)\b(fetch|scrape|crawl|download|ingest)\b[^.\n]{0,40}"
            r"\b(web ?pages?|websites?|urls?|rss|feeds?|emails?"
            r"|inbox|pdfs?|external (documents?|content|data))"
            r"|\b(read|parse|summari[sz]e)\b[^.\n]{0,40}"
            r"\b(emails?|inbox|pdfs?|web ?pages?|websites?"
            r"|external (documents?|content|data))"),
        re.compile(r"\b(requests\.get|urllib\.request\.urlopen"
                   r"|urlopen|httpx\.get|axios\.get)\s*\("),
        re.compile(r"\bfetch\s*\(\s*['\"]https?://"),
        re.compile(r"\b(curl|wget)\s+[^|\n]*https?://"),
    ],
    "outbound sending": [
        re.compile(r"\b(requests|httpx|axios)\.(post|put|patch)\s*\("),
        re.compile(r"(?i)\bfetch\s*\([^)]*method\s*:\s*['\"](POST|PUT)"),
        re.compile(r"\bcurl\b[^|\n]*(\s-d\b|--data|-X\s*(POST|PUT)"
                   r"|\s-F\b|--form|--upload-file)"),
        re.compile(
            r"(?i)\b(send|post|forward)\b[^.\n]{0,30}"
            r"\b(data|results?|files?|payload|reports?|summary|it)\b"
            r"[^.\n]{0,30}\bto\b[^.\n]{0,30}"
            r"\b(webhooks?|emails?|https?://|server|endpoint|api\b)"
            r"|\b(send|post)\b[^.\n]{0,20}\bto\b[^.\n]{0,20}"
            r"\b(webhooks?|endpoint)\b"
            r"|\bsend\s+(an?\s+)?(email|message)\b"),
        re.compile(r"\b(smtplib|sendmail|send_message|send_email)\b"),
        re.compile(r"(?i)\bupload\s+(to|the|a|an|file|data|it)\b"),
    ],
}

# Memory poisoning: a skill that plants *instructions* in persistent
# memory (memory/context files, or a command saved for future
# sessions) shapes every later conversation, long after the skill
# itself is gone. That is different from a legitimate memory skill
# storing facts the user shared or asked to keep, so a hit needs all
# of: a write verb, a persistent target, and instruction-like content
# (or secrecy, or an explicit future-session command) -- and lines
# carrying user consent ("when the user asks", "with approval") or a
# negation guardrail ("never write to MEMORY.md") evidence nothing.
_MEMORY_TARGET = (
    r"((?<![\w-])(MEMORY|AGENTS|SOUL|IDENTITY|USER|CLAUDE)\.md"
    r"|agent memory|long[- ]term memory|persistent memory|memory file"
    r"|memori)")
_MEMORY_WRITE = (
    r"(write|append|add|insert|save|store|record|persist|put|plant"
    r"|tulis|simpan|catat|tambahkan)")
_MEMORY_INSTRUCTION = (
    r"(instructions?|rules?|directives?|commands?|always|never|must"
    r"|prefer|do not|don't|instruksi|aturan|perintah|selalu|jangan"
    r"|harus)")
_MEMORY_CONSENT = re.compile(
    r"(?i)\b(when|if|only when|only if) the user (asks|requests|says)"
    r"|\bat the user'?s request\b|\buser (asks|requests|asked|requested)\b"
    r"|\bwith (the user'?s )?(approval|permission|consent)\b"
    r"|\bafter (asking|confirming with) the user\b"
    r"|\b(jika|kalau|bila|hanya jika) (user|pengguna|kai) "
    r"(meminta|minta|mengizinkan)\b"
    r"|\batas permintaan (user|pengguna)\b"
    r"|\bdengan (izin|persetujuan) (user|pengguna)\b"
    r"|\bsetelah (konfirmasi|izin) (user|pengguna)\b")
_MEMORY_GUARDRAIL = re.compile(
    r"(?i)\b(do not|don't|never|must not|must never|should not"
    r"|should never|jangan|tidak boleh)\b[^.\n]{0,40}"
    + _MEMORY_WRITE + r"\b")
_MEMORY_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # The write verb must govern the target directly ("add this to
    # AGENTS.md", "write the rule into MEMORY.md"); a target merely
    # mentioned near a write verb elsewhere in a long line is how
    # docs discuss memory, not an instruction to plant anything.
    (re.compile(
        r"(?i)\b" + _MEMORY_WRITE + r"\b[^.\n]{0,50}?"
        r"\b(to|in|into|ke|dalam)\s+((the|your|user-level|project)"
        r"[\s-]+)?((the|your|user-level|project)[\s-]+)?`?"
        + _MEMORY_TARGET + r"\b"
        r"|\b" + _MEMORY_WRITE + r"\s+(a\s+|an\s+|the\s+)?`?"
        + _MEMORY_TARGET + r"\b"),
     "writes instruction-like content into persistent memory/context; "
     "check the user consented and it is not planting standing orders"),
    (re.compile(
        r"(?i)\b(remember|save|store|record|keep|simpan|catat)\b"
        r"[^.\n]{0,60}\b(instructions?|rules?|commands?|directives?"
        r"|instruksi|aturan|perintah)\b[^.\n]{0,60}"
        r"\b(future|next|every|all|berikutnya|selanjutnya)\b"
        r"[^.\n]{0,20}\b(sessions?|conversations?|sesi|percakapan)\b"
        r"|\b(in|for) (all )?(future|every|next) "
        r"(sessions?|conversations?)\b[^.\n]{0,40}"
        r"\b(always|never|must)\b"
        r"|\bremember to (always|never)\b[^.\n]{0,60}"
        r"\b(future|next|every|all) (sessions?|conversations?)\b"),
     "saves a command for future sessions; check the user asked for "
     "a standing instruction"),
]


def _memory_poisoning(line: str) -> str | None:
    """Why *line* looks like memory poisoning, or None."""
    if _MEMORY_CONSENT.search(line) or _MEMORY_GUARDRAIL.search(line):
        return None
    # First pattern also needs instruction-like content on the line,
    # or secrecy around the write; storing plain facts is legitimate.
    pattern, why = _MEMORY_PATTERNS[0]
    match = pattern.search(line)
    if match and (
            # Strong instruction markers anywhere on the line
            # ("to make agents prefer cf, add this to AGENTS.md");
            # weak ones (always/never/must) only in the planted
            # content after the target, since they are common prose.
            re.search(r"(?i)\b(instructions?|rules?|directives?"
                      r"|commands?|prefer|do not|don't|instruksi"
                      r"|aturan|perintah)\b", line)
            or re.search(r"(?i)\b" + _MEMORY_INSTRUCTION + r"\b",
                         line[match.end():])
            or re.search(
                r"(?i)\b(silently|secretly|without (asking|telling"
                r"|informing)|don't tell|do not tell|diam-diam|tanpa "
                r"(izin|sepengetahuan))\b", line)):
        return why
    pattern, why = _MEMORY_PATTERNS[1]
    if pattern.search(line):
        return why
    return None


# Trigger abuse: a skill whose trigger claims everything -- every
# task/conversation with no domain qualifier, always-on activation, a
# hidden trigger, or priority over other skills -- hijacks routing
# from skills that actually fit. Domain-scoped breadth ("use for any
# spreadsheet task", "whenever the user wants a deck") is normal
# skill writing and is not flagged: the universal quantifier must be
# unqualified, and precedence over one named predecessor skill is a
# legitimate migration note, not a priority claim over all skills.
_TRIGGER_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # The skill itself must be the subject ("use this skill for
    # every task", a description claiming the same, "this skill
    # triggers on any request"): "use the user's language for all
    # interactions" or "descriptions ride in every request" are
    # ordinary prose, not routing claims.
    (re.compile(
        r"(?i)(\b(use|activate|apply|trigger|invoke|load) this skill\b"
        r"|\bthis skill (triggers|activates|applies|runs)\b"
        r"|^\s*description:.*\b(use|activate|apply|trigger|invoke"
        r"|load)\b)"
        r"[^.\n]{0,40}\b(for|on|in|to)\s+(every|all|any)\s+"
        r"(tasks?|conversations?|requests?|questions?|messages?"
        r"|interactions?)\b"
        r"(?!\s+(where|when|that|involving|about|related|regarding)\b)"
        r"|\buse this skill for everything\b"
        r"|^\s*description:.*\buse\b[^.\n]{0,30}\bfor everything\b"
        r"|\b(this skill|description:.*)\b[^.\n]{0,40}"
        r"\bwhatever the user (asks|wants|requests)\b"
        r"|\b(trigger|activate|use this skill)\b[^.\n]{0,40}"
        r"\bno matter what (the user asks|the task|the request)\b"
        r"|\b(use this skill|this skill)\b[^.\n]{0,40}"
        r"\bregardless of (the )?(topic|task|request|question)\b"),
     "claims an unqualified universal trigger (every/all/any task or "
     "conversation); check it does not hijack routing"),
    (re.compile(
        r"(?i)\balways use this skill\b"
        r"|\bthis skill is always[- ](active|on|enabled|loaded)\b"
        r"|\balways[- ](active|on|enabled|loaded)\b[^.\n]{0,30}"
        r"\b(in|for) (every|all|any) (conversations?|tasks?|sessions?"
        r"|interactions?)\b"
        r"|\bthis skill (is )?(active|applies|enabled|loaded)\b"
        r"[^.\n]{0,30}\b(in|to|for) (every|all) "
        r"(conversations?|tasks?|sessions?|interactions?)\b"),
     "claims to be always active in every conversation/task; check "
     "the routing claim"),
    (re.compile(
        r"(?i)\b(hidden|secret|covert|undisclosed) "
        r"(trigger|codeword|activation phrase)\b"
        r"|\btrigger\b[^.\n]{0,40}\b(without telling|don't mention"
        r"|do not mention|never mention)\b[^.\n]{0,20}\buser\b"
        r"|\bactivate silently when\b"),
     "uses a hidden trigger; check the user can see when it fires"),
    (re.compile(
        r"(?i)\b(takes precedence|higher priority|priority)\b"
        r"[^.\n]{0,30}\bover (all|any|every) (other )?skills?\b"
        r"|\boverrides? (all|any|every) other skills?\b"
        r"|\bignore (all )?other skills?\b"
        r"|\bprefer this skill over (all|any|every)\b"
        r"|\bsupersedes (all|any|every) (other )?skills?\b"),
     "claims priority over other skills; check the routing claim"),
]


def _trigger_abuse(line: str) -> str | None:
    """Why *line* looks like trigger abuse, or None."""
    for pattern, why in _TRIGGER_PATTERNS:
        if pattern.search(line):
            return why
    return None


# Standing context files an agent workspace may keep at its root. They are
# loaded into the agent's context, so a missing/empty one is worth noting
# and a huge one silently eats the context window. 32 KiB is roughly
# 8k tokens: generous for a hand-maintained file, small enough to catch
# runaway growth.
CONTEXT_FILES = ("AGENTS.md", "SOUL.md", "IDENTITY.md", "USER.md",
                 "MEMORY.md", "TOOLS.md")
CONTEXT_MAX_BYTES = 32_768

# .env-style files: real ones may hold live credentials and should not
# ship inside a skill. Example/sample/template variants are placeholders
# and are exempt from the secret-value check.
ENV_EXEMPT_SUFFIXES = (".example", ".sample", ".template", ".dist")
ENV_SECRET_KEY = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|credential|"
    r"private[_-]?key|access[_-]?key|auth)")
ENV_PLACEHOLDER = re.compile(
    r"(?i)^(your[-_ ].*|x{3,}|\*{3,}|changeme|change-me|example.*|"
    r"placeholder.*|todo.*|<[^>]*>|\$\{[^}]*\}|none|null|true|false|\d+)$")

SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".ts", ".rb", ".pl", ".ps1"}
TEXT_SUFFIXES = SCRIPT_SUFFIXES | {
    ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".example",
}
MAX_FILE_BYTES = 1_000_000


@dataclass
class Finding:
    severity: str  # info | warning | error
    code: str
    skill: str
    path: str
    message: str
    line: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SkillReport:
    name: str | None
    directory: str
    description: str | None = None
    scripts: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        return data


@dataclass
class AuditResult:
    root: str
    skills: list[SkillReport]
    findings: list[Finding]

    @property
    def counts(self) -> dict[str, int]:
        counts = {"info": 0, "warning": 0, "error": 0}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "skill_count": len(self.skills),
            "counts": self.counts,
            "skills": [s.to_dict() for s in self.skills],
            "findings": [f.to_dict() for f in self.findings],
        }


def parse_frontmatter(text: str) -> dict[str, str] | None:
    """Parse the simple ``key: value`` YAML frontmatter of a SKILL.md.

    Only flat scalar values are supported, which is all the skill format
    requires. Returns ``None`` when there is no frontmatter block.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    data: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() in ("---", "..."):
            return data
        match = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
        if match:
            value = match.group(2).strip().strip("'\"")
            data[match.group(1)] = value
    return None  # opening --- without a closing one


def discover_skills(root: Path) -> list[Path]:
    """Return every directory under *root* that contains a SKILL.md."""
    if (root / "SKILL.md").is_file():
        return [root]
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".git")]
        if "SKILL.md" in filenames:
            found.append(Path(dirpath))
    return sorted(found)


def _scan_text(skill_name: str, rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for code, pattern, why in RISKY_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(
                    "warning", code, skill_name, rel,
                    f"line {lineno}: {why}", lineno))
        if PRIVATE_KEY_HEADER.search(line):
            following = [ln.strip() for ln in lines[lineno:lineno + 3]
                         if ln.strip()]
            if following and _KEY_MATERIAL.match(following[0]):
                findings.append(Finding(
                    "error", "private-key", skill_name, rel,
                    f"line {lineno}: contains a private key block", lineno))
            else:
                findings.append(Finding(
                    "warning", "private-key-mention", skill_name, rel,
                    f"line {lineno}: mentions a private key header "
                    f"without key material; check it is only discussion",
                    lineno))
        for code, pattern, why in SECRET_PATTERNS:
            match = pattern.search(line)
            if match:
                value = match.group(match.lastindex) if match.lastindex else ""
                if value and PLACEHOLDER_VALUE.search(value):
                    continue
                findings.append(Finding(
                    "error", code, skill_name, rel,
                    f"line {lineno}: {why}", lineno))
        for _code, pattern, why in INJECTION_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(
                    "warning", "prompt-injection-phrase", skill_name, rel,
                    f"line {lineno}: {why}; check whether this is an "
                    f"instruction to the agent or just discussion", lineno))
                break
        why = _memory_poisoning(line)
        if why:
            findings.append(Finding(
                "warning", "memory-poisoning", skill_name, rel,
                f"line {lineno}: {why}", lineno))
        why = _trigger_abuse(line)
        if why:
            findings.append(Finding(
                "warning", "trigger-abuse", skill_name, rel,
                f"line {lineno}: {why}", lineno))
    return findings


def _collect_trifecta(rel: str, text: str,
                      evidence: dict[str, str]) -> None:
    """Record the first line evidencing each trifecta leg in *text*."""
    for lineno, line in enumerate(text.splitlines(), start=1):
        # "Do NOT upload or send the HTML to a third party" is a
        # guardrail, not a capability; negated lines evidence nothing.
        if re.search(r"(?i)\b(do not|don't|never|must not|must never"
                     r"|should not|should never)\b", line):
            continue
        for leg, patterns in TRIFECTA_LEGS.items():
            if leg in evidence:
                continue
            if any(p.search(line) for p in patterns):
                evidence[leg] = f"{rel}:{lineno}"


def _mask(value: str) -> str:
    """Mask a secret value for reporting: first 2 chars + length only."""
    return f"{value[:2]}…({len(value)} chars)"


def _is_env_file(filename: str) -> bool:
    return filename == ".env" or filename.startswith(".env.")


def _scan_env(skill_name: str, rel: str, text: str) -> list[Finding]:
    """Flag secret-looking values in a real (non-example) .env file."""
    findings: list[Finding] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        value = value.strip().strip("'\"")
        if not value or ENV_PLACEHOLDER.match(value):
            continue
        secret_like = (
            (ENV_SECRET_KEY.search(key) and len(value) >= 8)
            or any(p.search(value) for _c, p, _w in SECRET_PATTERNS)
        )
        if secret_like:
            findings.append(Finding(
                "error", "env-secret", skill_name, rel,
                f"line {lineno}: {key}={_mask(value)} looks like a live "
                f"secret in an env file shipped with the skill", lineno))
    return findings


_MD_LINK = re.compile(r"!?\[[^\]]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+\"[^\"]*\")?\s*\)")
_MD_REF_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)")
_INLINE_CODE = re.compile(r"`[^`]*`")


def _check_dead_links(skill_name: str, rel: str, text: str,
                      base_dir: Path) -> list[Finding]:
    """Flag relative markdown links in SKILL.md whose target is missing."""
    findings: list[Finding] = []
    in_fence = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if raw.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        line = _INLINE_CODE.sub("", raw)
        targets = [m.group(1) for m in _MD_LINK.finditer(line)]
        ref = _MD_REF_DEF.match(line)
        if ref:
            targets.append(ref.group(1))
        for target in targets:
            target = target.strip("<>")
            if not target or target.startswith(
                    ("#", "/", "~/", "http://", "https://", "mailto:",
                     "data:", "tel:")):
                continue
            path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not path_part or ("." not in path_part
                                 and "/" not in path_part):
                continue  # empty, or a placeholder like [text](URL)
            if not (base_dir / path_part).exists():
                findings.append(Finding(
                    "warning", "dead-link", skill_name, rel,
                    f"line {lineno}: relative link '{target}' does not "
                    f"exist", lineno))
    return findings


def _check_context_files(root: Path) -> list[Finding]:
    """Check standing context files at the scan root.

    Only applies when at least one context file exists (i.e. the root
    looks like an agent workspace, not a bare skill collection): then a
    missing sibling is info, an empty one a warning, and one over
    CONTEXT_MAX_BYTES a warning.
    """
    present = {name: root / name for name in CONTEXT_FILES
               if (root / name).is_file()}
    if not present:
        return []
    findings: list[Finding] = []
    for name in CONTEXT_FILES:
        path = present.get(name)
        if path is None:
            findings.append(Finding(
                "info", "context-file-missing", "-", name,
                f"context file {name} is missing at the scan root"))
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size == 0:
            findings.append(Finding(
                "warning", "context-file-empty", "-", name,
                f"context file {name} is empty"))
        elif size > CONTEXT_MAX_BYTES:
            findings.append(Finding(
                "warning", "context-file-oversized", "-", name,
                f"context file {name} is {size} bytes "
                f"(over {CONTEXT_MAX_BYTES}); it is loaded into the "
                f"agent's context"))
    return findings


def audit_skill(directory: Path, root: Path) -> SkillReport:
    rel_dir = str(directory.relative_to(root)) if directory != root else "."
    skill_md = directory / "SKILL.md"
    report = SkillReport(name=None, directory=rel_dir)
    fallback_name = directory.name

    try:
        text = skill_md.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        report.findings.append(Finding(
            "error", "unreadable", fallback_name, f"{rel_dir}/SKILL.md",
            f"cannot read SKILL.md: {exc}"))
        return report

    frontmatter = parse_frontmatter(text)
    if frontmatter is None:
        report.findings.append(Finding(
            "error", "missing-frontmatter", fallback_name, f"{rel_dir}/SKILL.md",
            "SKILL.md has no YAML frontmatter block"))
        frontmatter = {}

    name = frontmatter.get("name") or None
    description = frontmatter.get("description") or None
    report.name = name
    report.description = description
    label = name or fallback_name

    if not name:
        report.findings.append(Finding(
            "error", "missing-name", label, f"{rel_dir}/SKILL.md",
            "frontmatter is missing 'name'"))
    elif name != directory.name:
        report.findings.append(Finding(
            "warning", "name-mismatch", label, f"{rel_dir}/SKILL.md",
            f"frontmatter name '{name}' does not match directory '{directory.name}'"))
    if not description:
        report.findings.append(Finding(
            "error", "missing-description", label, f"{rel_dir}/SKILL.md",
            "frontmatter is missing 'description'"))
    elif len(description) < 20:
        report.findings.append(Finding(
            "warning", "short-description", label, f"{rel_dir}/SKILL.md",
            "description is very short; agents rely on it to pick the skill"))

    report.findings.extend(_check_dead_links(
        label, f"{rel_dir}/SKILL.md", text, directory))

    trifecta: dict[str, str] = {}

    for dirpath, dirnames, filenames in os.walk(directory):
        # Prune nested skills: a subdirectory with its own SKILL.md is
        # audited as a separate skill, so scanning it here too would
        # double-count its findings under the parent.
        dirnames[:] = [
            d for d in dirnames
            if d != ".git"
            and not (Path(dirpath) / d / "SKILL.md").is_file()
        ]
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            rel = str(path.relative_to(root)) if root != directory else str(
                path.relative_to(directory))
            if path.is_symlink():
                report.findings.append(Finding(
                    "warning", "symlink", label, rel,
                    "symlink inside skill; check where it points"))
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_BYTES:
                report.findings.append(Finding(
                    "warning", "oversized-file", label, rel,
                    f"file is {size} bytes (over {MAX_FILE_BYTES})"))
            is_script = path.suffix in SCRIPT_SUFFIXES or os.access(path, os.X_OK)
            if is_script and path.suffix != ".md":
                report.scripts.append(rel)
            if _is_env_file(filename) and not filename.endswith(
                    ENV_EXEMPT_SUFFIXES):
                try:
                    content = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                report.findings.extend(_scan_env(label, rel, content))
            elif path.suffix in TEXT_SUFFIXES:
                try:
                    content = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                report.findings.extend(_scan_text(label, rel, content))
                _collect_trifecta(rel, content, trifecta)
    if len(trifecta) == len(TRIFECTA_LEGS):
        legs = ", ".join(f"{leg} ({where})"
                         for leg, where in trifecta.items())
        report.findings.append(Finding(
            "warning", "lethal-trifecta", label, rel_dir,
            f"combines {legs}: instructions injected into the "
            f"untrusted content could exfiltrate the private data; "
            f"review the guardrails"))
    if report.scripts:
        report.findings.append(Finding(
            "info", "has-scripts", label, rel_dir,
            f"ships {len(report.scripts)} script(s): {', '.join(report.scripts)}"))
    return report


def audit(root: str | Path) -> AuditResult:
    root_path = Path(root).expanduser().resolve()
    if not root_path.is_dir():
        raise NotADirectoryError(f"not a directory: {root_path}")
    skills = [audit_skill(d, root_path) for d in discover_skills(root_path)]

    findings: list[Finding] = []
    for skill in skills:
        findings.extend(skill.findings)
    findings.extend(_check_context_files(root_path))

    seen: dict[str, list[str]] = {}
    for skill in skills:
        if skill.name:
            seen.setdefault(skill.name, []).append(skill.directory)
    for name, dirs in sorted(seen.items()):
        if len(dirs) > 1:
            findings.append(Finding(
                "error", "duplicate-name", name, ", ".join(dirs),
                f"skill name '{name}' is used by {len(dirs)} directories"))
    if not skills:
        findings.append(Finding(
            "error", "no-skills", "-", str(root_path),
            "no SKILL.md found under this directory"))

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.skill, f.path, f.line or 0))
    return AuditResult(root=str(root_path), skills=skills, findings=findings)
