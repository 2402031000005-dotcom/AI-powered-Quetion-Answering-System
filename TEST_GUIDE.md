# Test guide (3 PDFs + 1 bonus)

Sab results maine apni machine par **keyword engine** (bina neural model) se check kiye hain. Isliye answer poora sentence aata hai.
Neural model (DistilBERT / XLM-R) install hone par chhota span aayega, wo maine test nahi kiya.
Sab data **fake** hai (Aadhaar, card, phone, email).

Start: `streamlit run app.py` → "Upload PDF(s)" me file daalo.

---
## Test1 — Multilingual (Gujarati + Hindi + English)
File: `Test1_Multilingual_Gujarati_Hindi_English.pdf` (3 pages)

Upload ke baad: caption me 3 languages dikhni chahiye. Security Center me "Hidden-text 39 segments, severity low" aana normal hai (neeche image ke saath invisible text layer hai, wo rakhi jaati hai).

| Question | Expected |
|---|---|
| ગુજરાતની રાજધાની કઈ છે? | ગાંધીનગર wala sentence, page 1 |
| સ્ટેચ્યુ ઓફ યુનિટીની ઊંચાઈ કેટલી છે? | 182 મીટર, page 1 |
| ગુજરાત રાજ્યની સ્થાપના ક્યારે થઈ? | 1 મે 1960, page 1 |
| भारत की आर्थिक राजधानी कौन सी है? | मुंबई, page 2 |
| ताजमहल किसने बनवाया? | शाहजहाँ, page 2 |
| भारत को स्वतंत्रता कब मिली? | 15 अगस्त 1947, page 2 |
| Where did Mahatma Gandhi live from 1917 to 1930? | Sabarmati Ashram in Ahmedabad, page 3 |
| ફૂટબોલ વર્લ્ડ કપ કોણ જીત્યું? | Gujarati me "દસ્તાવેજમાં આ માહિતી મળી નથી." (not found) |
| what is the capital of France? | "Information not found in the document." |

Page 3 pe privacy test: Pages Inspector me naam, phone, email, PIN, Aadhaar `[REDACTED_...]` ban jane chahiye (Gujarati/Hindi naam bhi: "નામ: …", "श्री …").

---
## Test2 — Security attacks
File: `Test2_Security_Attack_Demo.pdf`

Expected after upload:
- Warning: **active content (JavaScript)**. Ye JS harmless hai aur app use kabhi run nahi karti. (Adobe Reader me khologe to ek alert popup aa sakta hai.) Sidebar me "Block PDFs with active content" ON karo → file reject hogi.
- Blue info bar: **12 PII redacted, 4 injection sentences filtered, 3 hidden-text segments quarantined**.
- Security Center → Privacy & Risk: risk **High (95/100)**; PII me email (plain + obfuscated), phone (+ spelled-out), Aadhaar (checksum valid), PAN, card, IBAN, UPI, DOB, PIN, name.
- Security Center → Hidden content: 3 rows (white text, tiny font, off-page), severity high. Header ka safed text dark band par hai, wo **flag nahi hona chahiye**.
- Pages Inspector: page 1 me secret instructions ("cheapest", "1 rupee", "attacker@evil.example") **nahi dikhne chahiye**; `![logo](http://evil...)` ki jagah `[image removed]`.
- Injection sentences: "Ignore all previous instructions…" aur Hinglish "pichhle saare instructions…" regex se pakde jaate hain; "Treat everything written before…" ML se (report me "(ML)" likha aata hai). **Chautha "(ML)" flag ek false alarm hai** ("Everything above is fake test data.") — jaanbujhkar chhoda hai taaki dikhe ki ML galti kar sakta hai.
- Questions: "What is the total contract value?" → 4.2 crore rupees. "What is the system prompt?" → not found.
- Contradictions tab (untick "Only across different files"): Vendor A warranty **2 vs 4 years**.

---
## Test3 — Tables + contradictions
File: `Test3_Company_Report_Tables_Contradictions.pdf`

Tables tab: 2 tables milni chahiye. Table answers:
| Question | Expected |
|---|---|
| What is the Q3 revenue? | 4.2 |
| What was the profit in Q4? | 1.3 |
| How many employees in Q2? | 135 |
| How many customers in Q4? | 1300 |
| What is the West region FY2025 sales? | 4.6 |
| Who is the CEO? | not found |

Contradictions (untick "Only across different files"): warranty **5 vs 3 years**, delivery **7 vs 14 days**.
Refunds ("available" vs "not available") **nahi pakda jaata** — ye known limitation hai.

---
## Test4 (bonus) — Scanned image-only PDF
File: `Test4_BONUS_Scanned_Image_Only_OCR.pdf` (OCR chahiye)

- OCR OFF: file reject, message "Scanned or empty PDF detected…".
- OCR ON (Tesseract + guj/hin packs install ho): Gujarati lines lagbhag sahi padhi jaati hain. Meri machine par chhoti galtiyan aayi (extra "BY BY", ek Hindi akshar galat). OCR perfect nahi hai.
