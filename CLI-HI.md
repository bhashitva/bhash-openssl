# bhash-openssl का उपयोगकर्ता मार्गदर्शक

यह मार्गदर्शक Linux और Windows के x86-64 संस्करणों के लिए है। इसमें स्थानीय परीक्षण के लिए प्रमाणपत्र बनाना, TLS कनेक्शन जाँचना, फ़ाइलों पर हस्ताक्षर करना और उन्हें कूटबद्ध करना शामिल है। उदाहरणों में `bhash-openssl` का अर्थ इसी परियोजना का प्रोग्राम है। जहाँ अलग से `openssl` लिखा है, वहाँ OpenSSL उपयोगिता चाहिए।

## 1. स्थापना और पहले आदेश

स्रोत से बनाने के लिए JDK 17 या नया संस्करण और [Bhash 0.34.0 कंपाइलर](https://github.com/bhashitva/bhash/releases/download/bhash-0.34.0/bhash-compiler-0.34.0.jar) चाहिए। परियोजना की मूल निर्देशिका से अपने सिस्टम के आदेश चलाएँ। JAR का पथ अपने कंप्यूटर के अनुसार बदलें।

**Linux** पर Bash, LLVM Clang 18, GNU binutils और C कंपाइलर रखें।

```bash
export BHASH_COMPILER_JAR=/opt/bhash/bhash-compiler-0.34.0.jar
bash tools/build_pki.sh
export PATH="$PWD/build:$PATH"
bhash-openssl -help
```

**Windows** पर PowerShell, Windows SDK और LLVM के `clang`, `lld-link`, `llvm-lib` चाहिए।

```powershell
$env:BHASH_COMPILER_JAR = 'C:\bhash\bhash-compiler-0.34.0.jar'
./tools/build-windows.ps1
$env:Path = "$PWD\build\windows;$env:Path"
bhash-openssl -help
```

पहले से बनी फ़ाइल उपलब्ध हो तो उसकी निर्देशिका को `PATH` में जोड़कर सीधे सहायता देखें। उदाहरण एक नई, निजी कार्य निर्देशिका में चलाएँ। अलग-अलग उदाहरणों में एक ही नाम की फ़ाइल हो तो नया नाम चुनें। प्रोग्राम प्रायः मौजूदा आउटपुट फ़ाइल पर लिखने से इनकार करता है। शेल का `>` चिह्न फ़ाइल को पहले ही खाली कर सकता है।

```text
bhash-openssl genpkey -help
bhash-openssl s_client -help
bhash-openssl rand -hex 16
```

अंतिम आदेश से 32 हेक्स अंक दिखेंगे। सफल आदेश का निकास कोड सामान्यतः `0` है। Bash में तुरंत `echo $?` और PowerShell में `$LASTEXITCODE` देखें। त्रुटि संदेश और TLS विवरण मानक त्रुटि धारा पर आते हैं। बाइनरी डेटा के लिए `-out` का उपयोग करें। उदाहरणों में एक पंक्ति एक आदेश है। रिक्त स्थान वाले पथ उद्धरण चिह्नों में रखें।

### उपलब्ध आदेश और एल्गोरिदम

`list` से इस संस्करण के आदेश, विकल्प और एल्गोरिदम देखें। `-1` सबसे पहले देने पर हर पंक्ति में एक आदेश मिलता है। `-options` में आदेश का नाम दें। हर विकल्प के आगे उसके तर्क का प्रकार लिखा होता है। डैश का अर्थ है कि विकल्प के साथ कोई मान नहीं देना है।

```text
bhash-openssl list -1 -commands
bhash-openssl list -options kdf
bhash-openssl list -digest-algorithms -select SHA256
bhash-openssl list -mac-algorithms -kdf-algorithms
bhash-openssl list -tls-groups -tls1_2
bhash-openssl list -tls-groups -tls1_3
```

`-all-algorithms` से सभी उपलब्ध श्रेणियाँ देखें। `-select` से सूची में दिए गए नाम को बड़े या छोटे अक्षरों में खोजें। एल्गोरिदम की सूची में लाइब्रेरी की क्षमताएँ भी शामिल हैं। किसी आदेश के लिए उसके विकल्प अलग से देखें। `-tls-groups` का डिफ़ॉल्ट TLS 1.3 है। पूरी सूची के लिए `list -help` चलाएँ।

### आदेश कहाँ मिलेंगे

| काम | आदेश | अनुभाग |
| --- | --- | --- |
| यादृच्छिक बाइट और कुंजियाँ | `rand`, `genpkey`, `genrsa`, `pkey`, `pkcs8`, `pkeyutl` | 2 |
| हैश, HMAC, कुंजी व्युत्पत्ति और हस्ताक्षर | `dgst`, `mac`, `kdf` | 3 |
| प्रमाणपत्र अनुरोध, जारी करना, निरीक्षण और जाँच | `req`, `x509`, `verify`, `ocsp` | 4–5 |
| निरस्तीकरण और जारी किए गए प्रमाणपत्रों का रिकॉर्ड | `crl`, `ca` | 6 |
| TLS, DTLS और QUIC परीक्षण | `s_server`, `s_client` | 7 |
| पासवर्ड से सुरक्षित पहचान फ़ाइल | `pkcs12` | 8 |
| फ़ाइल कूटलेखन | `enc` | 9 |
| प्राप्तकर्ताओं के लिए कूटलेखन और हस्ताक्षर | `cms` | 10 |

## 2. यादृच्छिक बाइट और कुंजियाँ

### pkeyutl

`pkeyutl` में ML-KEM-512, ML-KEM-768 और ML-KEM-1024 का उपयोग कर सकते हैं। भेजने वाला प्राप्तकर्ता की सार्वजनिक कुंजी से एक साझा गुप्त मान और कूटपाठ बनाता है। प्राप्तकर्ता उसी कूटपाठ और अपनी निजी कुंजी से साझा गुप्त मान निकालता है।

```text
bhash-openssl genpkey -algorithm ML-KEM-768 -out recipient.pem
bhash-openssl pkey -in recipient.pem -pubout -out recipient-public.pem
bhash-openssl pkeyutl -encap -inkey recipient-public.pem -pubin -out ciphertext.bin -secret sender.bin
bhash-openssl pkeyutl -decap -inkey recipient.pem -in ciphertext.bin -secret recipient.bin
```

कुंजी का PEM या DER प्रारूप अपने आप पहचाना जाता है। चाहें तो `-keyform PEM` या `-keyform DER` दें। `-encap` के साथ `-secret` अनिवार्य है और `-pubin` वैकल्पिक है। `-out` के बिना कूटपाठ मानक आउटपुट पर मिलता है। `-decap` के साथ `-in` के बिना कूटपाठ मानक इनपुट से पढ़ा जाता है। गुप्त मान को फ़ाइल में लिखने के लिए `-secret` या `-out` में से एक दें। दोनों छोड़ने पर यह मानक आउटपुट पर मिलता है।

केवल कूटपाठ भेजें। 32 बाइट के साझा गुप्त मान की फ़ाइल को निजी रखें। गलत लंबाई का कूटपाठ अस्वीकार होता है। सही लंबाई के कूटपाठ में बदलाव होने पर अलग गुप्त मान मिल सकता है।

#### ML-DSA और SLH-DSA हस्ताक्षर और सत्यापन

`pkeyutl` से ML-DSA-44, ML-DSA-65, ML-DSA-87 और SLH-DSA के सभी 12 विकल्पों की PEM या DER कुंजियों के साथ मूल संदेश पर हस्ताक्षर कर सकते हैं। `-rawin` वैकल्पिक है। `-digest` का उपयोग नहीं होता।

```text
bhash-openssl genpkey -algorithm ML-DSA-65 -out signer.pem
bhash-openssl pkey -in signer.pem -pubout -out signer-public.pem
bhash-openssl pkeyutl -sign -inkey signer.pem -in message.bin -out message.sig -pkeyopt context-string:example
bhash-openssl pkeyutl -verify -pubin -inkey signer-public.pem -in message.bin -sigfile message.sig -pkeyopt context-string:example
```

SLH-DSA के लिए भी यही विकल्प हैं। उदाहरण में SHAKE-256f कुंजी का उपयोग किया गया है।

```text
bhash-openssl genpkey -algorithm SLH-DSA-SHAKE-256f -out slh-signer.pem
bhash-openssl pkey -in slh-signer.pem -pubout -out slh-public.pem
bhash-openssl pkeyutl -sign -inkey slh-signer.pem -in message.bin -out slh.sig
bhash-openssl pkeyutl -verify -pubin -inkey slh-public.pem -in message.bin -sigfile slh.sig
```

`-in` के बिना संदेश मानक इनपुट से पढ़ा जाता है। `-out` के बिना हस्ताक्षर बाइनरी रूप में और सत्यापन का परिणाम पाठ के रूप में मानक आउटपुट पर मिलता है। सत्यापन में `-sigfile` अनिवार्य है। सार्वजनिक कुंजी के लिए `-pubin` दें। निजी कुंजी से सत्यापन करते समय इसे छोड़ दें। सफल सत्यापन पर निकास स्थिति 0 और विफलता पर 1 होती है।

संदर्भ वैकल्पिक है। अधिकतम 255 बाइट के एक ही संदर्भ का उपयोग दोनों आदेशों में करें। बाइनरी संदर्भ के लिए `-pkeyopt hexcontext-string:6578616d706c65` लिख सकते हैं। यह उदाहरण के `example` के बराबर है।

### rand

ऑपरेटिंग सिस्टम से यादृच्छिक बाइट लें। संख्या एन्कोडिंग से पहले की है। `K`, `M`, `G`, `T` क्रमशः 1024 की पहली से चौथी घात के गुणक हैं। संख्या 1 से 2⁶¹−1 तक रखें। बिना प्रारूप विकल्प के आउटपुट बाइनरी है। `-hex` एक पंक्ति में छोटे अक्षरों वाले हेक्स अंक और `-base64` अधिकतम 64 वर्ण प्रति पंक्ति देता है।

```text
bhash-openssl rand -hex 32
bhash-openssl rand -base64 48
bhash-openssl rand -out secret.bin 1K
```

अंतिम फ़ाइल 1024 बाइट की होगी। गोपनीय सामग्री स्क्रीन पर दिखाने के बजाय नई फ़ाइल चुनें। Linux पर निजी आउटपुट की अनुमति `0600` होती है। Windows पर सुरक्षित ACL लगती है।

### genpkey और genrsa

```text
bhash-openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem
bhash-openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa3072.pem
bhash-openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -outform DER -out rsa4096.der
bhash-openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec.pem
bhash-openssl genpkey -algorithm EC -pkeyopt group:secp521r1 -out p521.pem
bhash-openssl genpkey -algorithm ED25519 -out ed.pem
bhash-openssl genpkey -algorithm ML-KEM-768 -out kem.pem
bhash-openssl genpkey -algorithm ML-DSA-65 -outform DER -out signing.der
bhash-openssl genpkey -algorithm SLH-DSA-SHAKE-128f -out slh.pem
bhash-openssl genrsa -out ca.key 2048
```

RSA के लिए `genpkey` का मूल आकार 2048 बिट और सार्वजनिक घातांक 65537 है। `rsa_keygen_bits` से 3072 या 4096 बिट भी चुन सकते हैं। EC के लिए `P-256`, `prime256v1` और `secp256r1` एक ही वक्र के नाम हैं। P-521 के लिए `P-521` या `secp521r1` दें। वक्र चुनने के लिए `ec_paramgen_curve` या `group` विकल्प इस्तेमाल करें। Ed25519 को अतिरिक्त विकल्प नहीं चाहिए। `genrsa` पुराने RSA कार्यप्रवाह के लिए उपयोगी है। निजी कुंजियाँ बिना पासवर्ड के लिखी जाती हैं। `genpkey` में `-outform DER` बाइनरी फ़ाइल देता है। निजी कुंजी की फ़ाइल किसी दूसरे व्यक्ति को न भेजें।

### pkey

RSA-3072, RSA-4096 और P-521 की निजी कुंजियाँ PEM और DER में पढ़ और लिख सकते हैं। `pkey` सामान्य रूप से बिना पासवर्ड वाली PKCS#8 कुंजी लिखता है। RSA के लिए PKCS#1 और EC के लिए SEC1 चुनने के लिए `-traditional` दें। `-check` निजी कुंजी की जाँच करता है और `-pubout` सार्वजनिक कुंजी निकालता है।

```text
bhash-openssl pkey -inform DER -in rsa4096.der -check -traditional -out rsa4096.pem
bhash-openssl pkey -in p521.pem -pubout -outform DER -out p521-public.der
bhash-openssl pkey -pubin -inform DER -in p521-public.der -pubcheck -noout
```

SLH-DSA के लिए `SLH-DSA-SHA2-` या `SLH-DSA-SHAKE-` के बाद `128s`, `128f`, `192s`, `192f`, `256s` या `256f` लिखें। सभी 12 विकल्पों में निजी कुंजी बिना पासवर्ड के PKCS#8 प्रारूप में और सार्वजनिक कुंजी SubjectPublicKeyInfo प्रारूप में मिलती है। दोनों के लिए PEM और DER उपलब्ध हैं। निजी कुंजी पढ़ते समय `pkey` सार्वजनिक मूल मान की दोबारा गणना करता है और अंतर मिलने पर कुंजी अस्वीकार करता है।

```text
bhash-openssl pkey -in slh.pem -check -noout
bhash-openssl pkey -in slh.pem -pubout -outform DER -out slh-public.der
bhash-openssl pkey -pubin -inform DER -in slh-public.der -pubcheck -text_pub -noout
```

हस्ताक्षर की कुंजी बनाने के लिए `ML-DSA-44`, `ML-DSA-65` या `ML-DSA-87` चुनें। ML-KEM के लिए `ML-KEM-512`, `ML-KEM-768` या `ML-KEM-1024` चुनें। इन विकल्पों के साथ `-pkeyopt` की आवश्यकता नहीं है। `pkey` बिना पासवर्ड वाली PKCS#8 निजी कुंजी में बीज, विस्तारित कुंजी या दोनों पढ़ता है। दोनों मिलने पर यह जाँचता है कि बीज से वही विस्तारित कुंजी बनती है। बीज उपलब्ध होने पर आउटपुट में दोनों शामिल होते हैं। सार्वजनिक कुंजी SubjectPublicKeyInfo प्रारूप में मिलती है।

```text
bhash-openssl pkey -inform DER -in signing.der -check -noout
bhash-openssl pkey -inform DER -in signing.der -pubout -out signing-public.pem
bhash-openssl pkey -pubin -in signing-public.pem -pubcheck -noout
bhash-openssl pkey -in kem.pem -check -noout
bhash-openssl pkey -in kem.pem -pubout -outform DER -out kem-public.der
bhash-openssl pkey -pubin -inform DER -in kem-public.der -pubcheck -text_pub -noout
```

```text
bhash-openssl pkey -in rsa.pem -check -noout
bhash-openssl pkey -in rsa.pem -pubout -out rsa-public.pem
bhash-openssl pkey -in ec.pem -pubout -outform DER -out ec-public.der
bhash-openssl pkey -pubin -inform DER -in ec-public.der -pubcheck -text_pub -noout
bhash-openssl pkey -in ec.pem -traditional -out ec-sec1.pem
```

`-pubin` सार्वजनिक कुंजी पढ़ता है। `-pubout` निजी कुंजी से सार्वजनिक हिस्सा निकालता है। `-check` निजी कुंजी की संगति और `-pubcheck` सार्वजनिक कुंजी की वैधता जाँचता है। `-text_pub` सार्वजनिक विवरण दिखाता है। `-text` में निजी अंश भी आ सकते हैं। `-noout` एन्कोड की गई कुंजी का आउटपुट रोकता है।

PEM पाठ और DER बाइनरी है। `-inform` और `-outform` का डिफ़ॉल्ट PEM है। निजी आउटपुट PKCS#8 है। `-traditional` से RSA में PKCS#1 और EC में SEC1 मिलता है। सार्वजनिक कुंजी का प्रारूप SubjectPublicKeyInfo है। सार्वजनिक RSA कुंजी पढ़ने में 3072 और 4096 बिट भी स्वीकार होते हैं।

### pkcs8

निजी कुंजी का प्रारूप बदलने के लिए `pkcs8` का उपयोग करें। इनपुट और आउटपुट का डिफ़ॉल्ट प्रारूप PEM है। DER के लिए क्रमशः `-inform DER` और `-outform DER` दें। `-topk8` से PKCS#8 कुंजी बनती है। इस विकल्प के साथ `-nocrypt` देने पर कुंजी बिना एन्क्रिप्शन के लिखी जाती है।

```text
bhash-openssl pkcs8 -topk8 -in rsa.pem -passout file:password.txt -out encrypted.pem
bhash-openssl pkcs8 -in encrypted.pem -passin file:password.txt -out clear.pem
bhash-openssl pkcs8 -topk8 -nocrypt -in clear.pem -outform DER -out clear.der
bhash-openssl pkcs8 -topk8 -in encrypted.pem -passin file:password.txt -passout file:new-password.txt -outform DER -out encrypted.der
```

`-topk8` के बिना एन्क्रिप्ट की गई PKCS#8 कुंजी पढ़ी जाती है और आउटपुट बिना एन्क्रिप्शन के लिखा जाता है। सादा PKCS#8 इनपुट पढ़ने के लिए `-nocrypt` दें। RSA और EC कुंजियों के लिए `-traditional` से पुराना PEM प्रारूप मिलता है। इसी दिशा में DER आउटपुट के लिए RSA में PKCS#1 और EC में SEC1 का उपयोग होता है।

एन्क्रिप्शन में PBES2, PBKDF2-HMAC-SHA256 और AES-256-CBC का उपयोग होता है। `-v2` से `aes-128-cbc`, `aes-192-cbc` या `aes-256-cbc` चुनें। `-iter` से पुनरावृत्तियों की संख्या और `-saltlen` से सॉल्ट की लंबाई बाइट में तय करें। डिफ़ॉल्ट मान क्रमशः 2048 और 16 हैं। पासवर्ड फ़ाइल में 1 से 63 मुद्रण योग्य ASCII अक्षर रखें। आउटपुट के लिए नया फ़ाइल नाम दें।

## 3. हैश, HMAC और फ़ाइल हस्ताक्षर

दो परीक्षण फ़ाइलें `report.txt` और `notes.txt` बनाएँ। फ़ाइल का एक भी बाइट बदलने से हैश बदलता है। `dgst` बिना फ़ाइल नाम के मानक इनपुट पढ़ता है। डिफ़ॉल्ट SHA-256 है। कई फ़ाइलें देने पर उसी क्रम में अलग-अलग परिणाम मिलते हैं।

```text
bhash-openssl dgst report.txt
bhash-openssl dgst -sha384 -c report.txt
bhash-openssl dgst -sha512 -r report.txt notes.txt
bhash-openssl dgst -sha256 -binary -out report.sha256 report.txt
bhash-openssl dgst -sha256 -mac HMAC -macopt hexkey:000102ff report.txt
```

`-c` हेक्स बाइटों के बीच कोलन रखता है। `-r` पहले हैश लिखता है। `-binary` में SHA-256 के लिए ठीक 32 बाइट मिलते हैं। HMAC साझा कुंजी से संदेश की प्रामाणिकता जाँचता है। `-hmac` पाठ कुंजी लेता है। उदाहरण की कुंजी सार्वजनिक परीक्षण मान है। वास्तविक रहस्य कमांड लाइन में देने पर वह शेल इतिहास या प्रक्रिया सूची में दिख सकता है।

```text
bhash-openssl dgst -sha256 -sign rsa.pem -out report.sig report.txt
bhash-openssl dgst -sha256 -verify rsa-public.pem -signature report.sig report.txt
bhash-openssl dgst -sha256 -prverify rsa.pem -signature report.sig report.txt
```

एक बार में एक फ़ाइल पर SHA-256 के साथ RSA-2048 PKCS#1 v1.5 या ECDSA P-256 हस्ताक्षर करें। हस्ताक्षर अलग बाइनरी फ़ाइल में है। DER कुंजी के लिए `-keyform DER` जोड़ें। जाँच के लिए विश्वसनीय स्रोत से प्राप्त सार्वजनिक कुंजी लें। फ़ाइल की प्रतिलिपि में एक अक्षर बदलकर जाँच दोहराएँ। बदली फ़ाइल पर निकास कोड शून्य से अलग होगा।

### mac से HMAC बनाना

एक फ़ाइल या मानक इनपुट के लिए HMAC निकालें। अंतिम तर्क `HMAC` रखें। `-digest` या `-macopt digest:नाम` से SHA1, SHA256, SHA384 या SHA512 चुनें। पाठ कुंजी के लिए `-macopt key:पाठ` और हेक्स कुंजी के लिए `-macopt hexkey:हेक्स` दें। हेक्स में हर बाइट के लिए दो अंक लगातार लिखें।

```text
bhash-openssl mac -digest SHA256 -macopt hexkey:000102ff -in report.txt HMAC
bhash-openssl mac -macopt digest:SHA384 -macopt "key:test key" -binary -out report.tag HMAC < report.txt
```

`-in` छोड़ने पर या `-in -` देने पर आदेश मानक इनपुट पढ़ता है। डिफ़ॉल्ट आउटपुट बड़े अक्षरों में हेक्स है। मानक आउटपुट पर अंत में नई पंक्ति जुड़ती है। `-out` से फ़ाइल में लिखते समय नई पंक्ति नहीं जुड़ती। `-binary` से सीधे बाइट मिलते हैं। उदाहरण में सार्वजनिक परीक्षण कुंजियाँ हैं। कमांड लाइन में दी गई कुंजी शेल इतिहास या प्रक्रिया सूची में दिख सकती है।

### kdf से कुंजी निकालना

`-keylen` में आउटपुट की लंबाई बाइट में दें। अंतिम तर्क `HKDF` या `PBKDF2` रखें। `-digest` या `-kdfopt digest:नाम` से SHA1, SHA256, SHA384 या SHA512 चुनें। ये उदाहरण सार्वजनिक परीक्षण मानों का उपयोग करते हैं।

```text
bhash-openssl kdf -keylen 42 -digest SHA256 -kdfopt hexkey:000102ff -kdfopt salt:test-salt -kdfopt info:label HKDF
bhash-openssl kdf -keylen 32 -binary -out derived.bin -kdfopt digest:SHA256 -kdfopt pass:test-password -kdfopt hexsalt:000102030405060708090a0b0c0d0e0f -kdfopt iter:100000 -kdfopt pkcs5:0 PBKDF2
```

HKDF में डाइजेस्ट और `key` या `hexkey` देना ज़रूरी है। सॉल्ट वैकल्पिक है। कई `info` और `hexinfo` मान उसी क्रम में जुड़ते हैं। डिफ़ॉल्ट विधि `EXTRACT_AND_EXPAND` है। केवल प्रारंभिक कुंजी निकालने के लिए `-kdfopt mode:EXTRACT_ONLY` दें और लंबाई डाइजेस्ट के बराबर रखें। उसी कुंजी से अधिक बाइट निकालने के लिए `-kdfopt mode:EXPAND_ONLY` दें। अधिकतम 255 डाइजेस्ट खंड मिल सकते हैं।

PBKDF2 में `pass` या `hexpass` और `salt` या `hexsalt` दें। डिफ़ॉल्ट SHA1 और 2048 पुनरावृत्तियाँ हैं। `-kdfopt pkcs5:0` के साथ कम से कम 1000 पुनरावृत्तियाँ, 16 बाइट का सॉल्ट और 14 बाइट का आउटपुट चाहिए। पुनरावृत्तियों और आउटपुट खंडों की संख्या का गुणनफल 10 लाख तक रखें।

डिफ़ॉल्ट आउटपुट में बड़े अक्षरों वाले हेक्स बाइटों के बीच कोलन और अंत में दो नई पंक्तियाँ होती हैं। सीधे बाइट पाने के लिए `-binary` दें। `-out` नई निजी फ़ाइल बनाता है। वास्तविक पासवर्ड या कुंजी कमांड लाइन में देने पर वे शेल इतिहास या प्रक्रिया सूची में दिखाई दे सकते हैं।

## 4. स्थानीय प्रमाणपत्र प्राधिकरण और सर्वर प्रमाणपत्र

इस अभ्यास में `RootCA` अपने हस्ताक्षर से मूल प्रमाणपत्र बनाता है। सर्वर अपनी निजी कुंजी से अनुरोध (CSR) बनाता है। CA उस अनुरोध पर हस्ताक्षर करता है। इस उदाहरण की मूल कुंजी और प्रमाणपत्र केवल स्थानीय परीक्षण के लिए रखें। सिस्टम के विश्वास भंडार में इन्हें जोड़ने की आवश्यकता नहीं है।

```text
bhash-openssl genrsa -out root.key 2048
bhash-openssl req -x509 -new -nodes -key root.key -sha256 -days 1024 -subj /CN=RootCA -out root.pem
bhash-openssl genrsa -out server.key 2048
bhash-openssl req -new -key server.key -subj /CN=example.test -out server.csr
```

`server.ext` नाम की साधारण पाठ फ़ाइल में नीचे की पंक्ति रखें। PowerShell में `Set-Content -Encoding ascii server.ext 'subjectAltName=DNS:example.test,IP:127.0.0.1'` भी चला सकते हैं।

```ini
subjectAltName=DNS:example.test,IP:127.0.0.1
```

```text
bhash-openssl x509 -req -in server.csr -CA root.pem -CAkey root.key -CAcreateserial -days 365 -sha256 -extfile server.ext -out server.pem
bhash-openssl verify -CAfile root.pem -verify_hostname example.test -verify_ip 127.0.0.1 server.pem
```

`-CAcreateserial` यादृच्छिक क्रमांक चुनता है। कोई क्रमांक फ़ाइल नहीं बनती। `-days` वैधता अवधि है। `-subj` में इस प्रोफ़ाइल का रूप `/CN=नाम` है। DNS और IP पहचान के लिए Subject Alternative Name (SAN) जोड़ें। `root.pem` सार्वजनिक विश्वास आधार है। `root.key` केवल जारी करने वाले के पास रहे। TLS सर्वर को `server.pem` और `server.key` चाहिए।

### अलग-अलग प्रकार की कुंजियों से प्रमाणपत्र जारी करना

विषय और जारीकर्ता के लिए अलग-अलग कुंजियाँ चुन सकते हैं। RSA-2048, P-256, P-384 और Ed25519 की बिना एन्क्रिप्शन वाली PEM कुंजियाँ समर्थित हैं। हस्ताक्षर की विधि जारीकर्ता की कुंजी से तय होती है। RSA और P-256 में SHA-256, P-384 में SHA-384 और Ed25519 में बिना अलग डाइजेस्ट के हस्ताक्षर होते हैं।

```text
bhash-openssl genpkey -algorithm ED25519 -out ed-root.key
bhash-openssl req -new -x509 -key ed-root.key -subj /CN=EdRoot -out ed-root.pem
bhash-openssl genpkey -algorithm EC -pkeyopt group:P-256 -out leaf.key
bhash-openssl req -new -key leaf.key -subj /CN=example.com -out leaf.csr
bhash-openssl x509 -req -in leaf.csr -CA ed-root.pem -CAkey ed-root.key -out leaf.pem
bhash-openssl req -new -x509 -key leaf.key -subj /CN=example.com -CA ed-root.pem -CAkey ed-root.key -out direct.pem
bhash-openssl verify -CAfile ed-root.pem leaf.pem
```

`x509 -req` पहले CSR के हस्ताक्षर की जाँच करता है। `req -x509` में `-CA` और `-CAkey` देने पर अलग CSR बनाए बिना प्रमाणपत्र जारी होता है। दोनों में जारीकर्ता का प्रमाणपत्र और उसकी निजी कुंजी मेल खानी चाहिए।

### मध्यवर्ती CA

`issuer.ext` में `basicConstraints=critical,CA:TRUE,pathlen:0` लिखें। इससे मध्यवर्ती CA अंतिम प्रमाणपत्र जारी कर सकता है। नीचे पहले से बना `server.csr` और `server.ext` फिर उपयोग होता है।

```text
bhash-openssl genrsa -out issuer.key 2048
bhash-openssl req -new -key issuer.key -subj /CN=Issuer -out issuer.csr
bhash-openssl x509 -req -in issuer.csr -CA root.pem -CAkey root.key -days 825 -sha256 -extfile issuer.ext -out issuer.pem
bhash-openssl x509 -req -in server.csr -CA issuer.pem -CAkey issuer.key -days 365 -sha256 -extfile server.ext -out issued.pem
bhash-openssl verify -CAfile root.pem -untrusted issuer.pem -verify_hostname example.test issued.pem
```

`-untrusted` से श्रृंखला बनाने के लिए मध्यवर्ती प्रमाणपत्र मिलता है। विश्वास `-CAfile` से आता है। श्रृंखला में अधिकतम एक मध्यवर्ती CA रखें। `verify` में नाम की जाँच के लिए स्पष्ट DNS SAN दें। TLS में एक पूरे बाएँ DNS खंड का वाइल्डकार्ड भी स्वीकार होता है।

## 5. प्रमाणपत्र पढ़ना, बदलना और जाँचना

```text
bhash-openssl x509 -in server.pem -noout -subject -issuer -serial -dates
bhash-openssl x509 -in server.pem -noout -ext subjectAltName,keyUsage
bhash-openssl x509 -in server.pem -noout -sha256 -fingerprint
bhash-openssl x509 -in server.pem -noout -text
bhash-openssl x509 -in server.pem -outform DER -out server.der
bhash-openssl x509 -in server.der -inform DER -out recovered.pem
bhash-openssl x509 -in server.pem -noout -checkend 2592000
```

एक बार में एक प्रमाणपत्र दें। फ़ाइल 64 KiB से छोटी हो। `-noout` प्रमाणपत्र की मूल प्रति छिपाता है। परिवर्तन में हस्ताक्षरित DER बाइट सुरक्षित रहते हैं। बाइनरी परिवर्तन और पाठ निरीक्षण अलग आदेशों में करें। `-checkend` में अवधि सेकंड में है। यहाँ 30 दिन के भीतर समाप्ति या पहले से समाप्त प्रमाणपत्र पर कोड `1` मिलेगा।

- `-startdate`, `-enddate`, `-dateopt iso_8601` और `-dateopt rfc_822` समय दिखाते हैं।
- `-nameopt RFC2253` या `-nameopt oneline` नाम का रूप बदलते हैं। `-pubkey` सार्वजनिक कुंजी और `-modulus` RSA मापांक दिखाता है।
- `-subject_hash` या `-hash`, `-issuer_hash` और `-ocspid` पहचान संबंधी मान दिखाते हैं। फ़िंगरप्रिंट का डिफ़ॉल्ट SHA-1 है। तुलना के लिए दोनों ओर एक ही एल्गोरिदम चुनें।
- `-text` में समय, सार्वजनिक कुंजी, हस्ताक्षर और एक्सटेंशन मिलते हैं। समाप्त प्रमाणपत्र भी पढ़ा जा सकता है। वैधता, विश्वास और पहचान जाँचने के लिए `verify` चलाएँ।

```text
bhash-openssl verify -CAfile root.pem -verify_hostname wrong.test server.pem
```

यह जाँच विफल होनी चाहिए। सही नाम के साथ भी विफलता हो तो तारीख, मशीन की घड़ी, जारी करने वाले का प्रमाणपत्र और SAN जाँचें। [PR #49](https://github.com/bhashitva/bhash-openssl/pull/49) और उसके बाद के संस्करणों में P-384/SHA-384 जारीकर्ता से हस्ताक्षरित श्रृंखला की जाँच भी समर्थित है। यह सुविधा P-384 सर्वर कुंजी बनाने से अलग है।

### ocsp

एक बार में एक प्रमाणपत्र की स्थिति जाँचें। `-issuer` में जारीकर्ता का और `-cert` में जाँचे जाने वाले प्रमाणपत्र का PEM फ़ाइल नाम दें। `-cert` की जगह `-serial` में दशमलव या `0x` से शुरू होने वाला हेक्साडेसिमल क्रमांक भी दे सकते हैं। पहचान के लिए डिफ़ॉल्ट SHA-1 है। SHA-256 के लिए `-sha256` दें।

```text
bhash-openssl ocsp -issuer issuer.pem -sha256 -cert leaf.pem -reqout request.der
bhash-openssl ocsp -reqin request.der -req_text
bhash-openssl ocsp -issuer issuer.pem -reqin request.der -respin response.der -CAfile root.pem -resp_text
bhash-openssl ocsp -issuer issuer.pem -cert leaf.pem -url http://127.0.0.1:8888/ -CAfile root.pem -timeout 10
```

नए अनुरोध में यादृच्छिक नॉन्स जुड़ता है। इसे हटाने के लिए `-no_nonce` दें। सहेजे गए उत्तर को मूल अनुरोध से मिलाने के लिए `-reqin` और `-respin` साथ दें। मूल अनुरोध उपलब्ध न हो तो उत्तर में इस्तेमाल की गई पहचान विधि चुनें। `-respout` से DER उत्तर सहेजें और `-text` से विवरण देखें। स्थानीय उत्तर का केवल निरीक्षण करने के लिए `-respin response.der -text -noverify` दें। इस स्थिति में सत्यापन नहीं होता।

सत्यापन में जारीकर्ता की श्रृंखला, उत्तर के हस्ताक्षर और `nextUpdate` की जाँच होती है। सत्यापित उत्तर में `good` वैध स्थिति, `revoked` निरस्तीकरण और `unknown` अज्ञात स्थिति दर्शाता है। निकास स्थिति 0 का अर्थ है कि उत्तर का सत्यापन सफल हुआ। प्रमाणपत्र की स्थिति अलग से पढ़ें। गलत या समय से बाहर के उत्तर पर स्थिति 1 मिलती है।

## 6. निरस्तीकरण और CA रिकॉर्ड

जारीकर्ता और प्रमाणपत्र धारक की कुंजियाँ अलग-अलग प्रकार की हो सकती हैं। दोनों के लिए RSA-2048, ECDSA P-256, ECDSA P-384 और Ed25519 उपलब्ध हैं। `crl` और `ca -gencrl` में जारीकर्ता की कुंजी से हस्ताक्षर विधि तय होती है। RSA-2048 और P-256 के लिए SHA-256 तथा P-384 के लिए SHA-384 चुना जाता है। चाहें तो क्रमशः `-sha256` या `-sha384` दें। Ed25519 के लिए अलग सार विकल्प छोड़ दें। CRL पर हस्ताक्षर के लिए जारीकर्ता के प्रमाणपत्र में `cRLSign` की अनुमति चाहिए। CA डेटाबेस के लिए `keyCertSign` भी चाहिए।

### crl से एक सूची बनाना

```text
bhash-openssl crl -CA issuer.pem -CAkey issuer.key -revoke issued.pem -days 7 -out issuer.crl
bhash-openssl verify -CAfile root.pem -untrusted issuer.pem -CRLfile issuer.crl -crl_check issued.pem
```

दूसरे आदेश का कोड `2` निरस्त प्रमाणपत्र के लिए है। अन्य सत्यापन विफलता पर `1` मिलता है। `-crl_check` अंतिम प्रमाणपत्र जाँचता है। `-crl_check_all` में मध्यवर्ती CA भी जाँचा जाता है। इसके लिए दोनों जारीकर्ताओं की वर्तमान, हस्ताक्षरित पूर्ण CRL एक PEM फ़ाइल में रखें। निरस्तीकरण जाँच हर बार स्पष्ट रूप से माँगें।

### ca से लगातार रिकॉर्ड रखना

एक जारीकर्ता के लिए अलग निजी डेटाबेस बनाएँ। एक ही डेटाबेस में चारों प्रकार की कुंजियों वाले प्रमाणपत्र दर्ज कर सकते हैं। यह उदाहरण नए प्रमाणपत्र को शुरू से दर्ज करता है।

```text
bhash-openssl ca -init -db issuer-db -CA issuer.pem
bhash-openssl x509 -req -db issuer-db -in server.csr -CA issuer.pem -CAkey issuer.key -extfile server.ext -days 365 -out tracked.pem
bhash-openssl ca -revoke tracked.pem -db issuer-db -CA issuer.pem
bhash-openssl ca -gencrl -db issuer-db -CA issuer.pem -CAkey issuer.key -days 7 -out current.crl
bhash-openssl verify -CAfile root.pem -untrusted issuer.pem -CRLfile current.crl -crl_check tracked.pem
```

डेटाबेस में 512 प्रमाणपत्र तक रख सकते हैं। `-revoke` दर्ज प्रमाणपत्र का सटीक मिलान करता है और दोबारा चलाने पर पहली निरस्तीकरण तिथि रखता है। नई CRL का क्रमांक बढ़ता है। आउटपुट लिखने में विफलता पर भी क्रमांक आरक्षित हो सकता है। Linux पर स्थानीय फ़ाइल प्रणाली रखें। Windows में लिखने वाले प्रक्रमों को लॉक से क्रमबद्ध किया जाता है।

## 7. TLS, DTLS और QUIC से कनेक्शन जाँचना

दो टर्मिनल एक ही कार्य निर्देशिका में खोलें। पहले में अनुभाग 4 का सर्वर चलाएँ। दूसरे में ग्राहक चलाएँ। ये आदेश स्थानीय TCP पर हैं। `-www` परीक्षण के लिए HTTP उत्तर देता है।

```text
bhash-openssl s_server -accept 127.0.0.1:4433 -cert server.pem -key server.key -alpn http/1.1 -www -naccept 1
```

```text
bhash-openssl s_client -connect 127.0.0.1:4433 -servername example.test -verify_hostname example.test -CAfile root.pem -alpn http/1.1 -showcerts -ign_eof
```

ग्राहक में `GET / HTTP/1.0` लिखकर Enter दबाएँ, फिर खाली पंक्ति भेजें। सफल वार्ता के बाद HTTP उत्तर मिलेगा। सर्वर एक कनेक्शन के बाद बंद होगा। अगली जाँच के लिए उसे फिर चलाएँ। Bash में ग्राहक को मानक इनपुट से अनुरोध भी दे सकते हैं।

```bash
printf 'GET / HTTP/1.0\r\n\r\n' | bhash-openssl s_client -connect 127.0.0.1:4433 -servername example.test -CAfile root.pem -alpn http/1.1 -ign_eof
```

### विकल्प और उनका प्रभाव

| उद्देश्य | विकल्प और व्यवहार |
| --- | --- |
| पता | डिफ़ॉल्ट स्थानीय पोर्ट 4433 है। IPv4, `localhost` या `[::1]:4433` दें। दूसरे DNS नाम के लिए ग्राहक में संख्यात्मक TCP DNS सर्वर `-dns पता:पोर्ट` दें। |
| सुनना | `-accept 0` पर सिस्टम पोर्ट चुनता है। `ACCEPT` के साथ पोर्ट देखें। सर्वर क्रम से कनेक्शन संभालता है। `-naccept` में विफल वार्ताएँ भी गिनी जाती हैं। |
| पहचान | `-servername` से SNI भेजें। `-noservername` इसे रोकता है। ग्राहक डिफ़ॉल्ट रूप से कनेक्शन का नाम या दिया गया SNI जाँचता है। `-verify_hostname` या `-verify_ip` से अपेक्षित पहचान अलग तय करें। |
| विश्वास | `-CAfile` में PEM मूल प्रमाणपत्र, `-CApath` में हैश वाली निर्देशिका दें। ग्राहक हमेशा श्रृंखला और SAN जाँचता है। `-verify_return_error` के साथ विफलता पर गैर-शून्य कोड मिलता है। |
| श्रृंखला | `-cert` में PEM पत्ती पहले रखें। `-cert_chain issuer.pem` से मध्यवर्ती प्रमाणपत्र जोड़ें। `-key` में बिना पासवर्ड की संबंधित RSA, P-256 या P-384 कुंजी दें। TLS 1.3 में Ed25519 भी उपलब्ध है। |
| प्रोटोकॉल | `-alpn h2,http/1.1` में अल्पविराम से सूची बनाएँ। सर्वर अपनी सूची का पहला साझा नाम चुनता है। HTTP परीक्षण के लिए दोनों ओर केवल `http/1.1` रखें। |
| कूट-विधि | डिफ़ॉल्ट TLS 1.3 है। इसके लिए `-ciphersuites` से एक सूट चुनें। TLS 1.2 के लिए `-tls1_2` और वैकल्पिक `-cipher` दें। |
| विवरण | `-brief` से संक्षिप्त जानकारी, `-showcerts` से प्राप्त PEM श्रृंखला और `-quiet` से सारांश छिपता है। विवरण मानक त्रुटि धारा में है। |
| इनपुट समाप्ति | `-ign_eof` पर उत्तर की प्रतीक्षा जारी रहती है। `-quiet` भी यही करता है। `-no_ign_eof` पर इनपुट समाप्त होते ही `close_notify` भेजें। |
| परीक्षण | `-rev` हर पंक्ति के बाइट उलटता है। ASCII पाठ से जाँचें। सामान्य मोड में दोनों ओर मानक इनपुट और आउटपुट से डेटा जाता है। |

TLS 1.2 से यही जाँच करने के लिए दोनों आदेशों में `-tls1_2` जोड़ें। P-256 सर्वर प्रमाणपत्र के साथ एक सूट चुनने के लिए `-cipher ECDHE-ECDSA-AES128-GCM-SHA256` दें। `-cipher` में कई नाम `:` से अलग करें। `ECDHE-RSA-` या `ECDHE-ECDSA-` के बाद `AES128-GCM-SHA256`, `AES256-GCM-SHA384` या `CHACHA20-POLY1305` जोड़ें। `-cipher` छोड़ने पर सभी छह सूट उपलब्ध हैं।

TLS 1.3 के मान्य सूट `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` और `TLS_CHACHA20_POLY1305_SHA256` हैं। उदाहरण के लिए दोनों आदेशों में `-ciphersuites TLS_AES_256_GCM_SHA384` जोड़ें। अलग-अलग अनिवार्य सूट चुनने पर वार्ता विफल होगी।

### UDP पर DTLS 1.2

ऊपर के दोनों आदेशों में `-dtls1_2` जोड़ें। सर्वर UDP पोर्ट पर एक समय में एक ग्राहक को सेवा देता है। ग्राहक सर्वर की प्रमाणपत्र श्रृंखला और पहचान जाँचता है। कुंजी विनिमय के लिए X25519 का उपयोग होता है। P-256 प्रमाणपत्र के लिए `-cipher ECDHE-ECDSA-AES128-GCM-SHA256` और RSA-2048 के लिए `-cipher ECDHE-RSA-AES128-GCM-SHA256` चुनें। विकल्प छोड़ने पर दोनों उपलब्ध हैं।

`-mtu 512` से UDP पेलोड की अधिकतम लंबाई 512 बाइट रखें। मान 256 से 1200 बाइट तक हो सकता है। डिफ़ॉल्ट 1200 बाइट है। वार्ता के दौरान खोए हुए पैकेट फिर भेजे जाते हैं। दोनों पक्षों के प्रमाणीकरण और OCSP स्टेपलिंग के लिए TLS चुनें।

### UDP पर QUIC v1

दोनों आदेशों में `-quic` और एक ही ALPN नाम दें। इस जाँच में ग्राहक की पहली द्विदिश धारा से अनुरोध और उत्तर भेजे जाते हैं। सर्वर एक समय में एक कनेक्शन संभालता है।

```text
bhash-openssl s_server -quic -accept 127.0.0.1:4433 -cert server.pem -key server.key -alpn bhash-test -www -naccept 1
```

```bash
printf 'GET / HTTP/1.0\r\n\r\n' | bhash-openssl s_client -quic -connect 127.0.0.1:4433 -servername example.test -CAfile root.pem -alpn bhash-test -ign_eof -showcerts
```

QUIC में TLS 1.3 के साथ डिफ़ॉल्ट सूट `TLS_AES_128_GCM_SHA256` है। `-ciphersuites` से एक सूट चुनें।

`-www` परीक्षण के लिए HTTP/1.0 उत्तर देता है। `-no_ign_eof` पर मानक इनपुट समाप्त होने के बाद ग्राहक धारा पर FIN भेजता है और उत्तर पढ़ता रहता है। दोनों पक्षों के प्रमाणीकरण और OCSP स्टेपलिंग के लिए TLS चुनें।

### TLS 1.3 और QUIC में कुंजी विनिमय समूह

दोनों आदेशों में `-groups` से समूहों की क्रमबद्ध सूची दें। विकल्प छोड़ने पर `X25519` चुना जाता है। अन्य नाम `MLKEM512`, `MLKEM768`, `MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768` और `SecP384r1MLKEM1024` हैं। वार्ता के सारांश और `-www` के उत्तर में `Group` के साथ चुना गया नाम दिखाई देता है।

ग्राहक की सूची में अधिकतम चार नामों के पहले `*` लगाएँ। ग्राहक इन समूहों के लिए पहले संदेश में ही कुंजी साझा करता है। बिना `*` के केवल पहले समूह की कुंजी भेजी जाती है। शेल में तारांकन वाली सूची को उद्धरण चिह्नों में रखें। `-groups DEFAULT` से `*X25519MLKEM768:*X25519` चुना जाता है।

सर्वर में एक ही प्राथमिकता स्तर के समूह `:` से अलग करें। सर्वर सूची के क्रम में ऐसा पहला समूह चुनता है जिसकी कुंजी ग्राहक ने भेजी है। अलग स्तरों के बीच `/` लिखें। ऊँचे स्तर के किसी समर्थित समूह की कुंजी उपलब्ध न होने पर सर्वर `HelloRetryRequest` से वह कुंजी माँगता है।

उदाहरण के लिए सर्वर में `-groups X25519MLKEM768:X25519` और ग्राहक में `-groups '*X25519:*X25519MLKEM768'` जोड़ें। दोनों कुंजियाँ मिलने पर सर्वर `X25519MLKEM768` चुनता है। ग्राहक में `-groups X25519:X25519MLKEM768` देने पर सर्वर तुरंत `X25519` चुनता है। इसी ग्राहक के साथ सर्वर में `-groups X25519MLKEM768/X25519` देने पर सर्वर पहले संकर समूह की कुंजी माँगता है।

### TLS 1.3 और QUIC में सत्र की जानकारी

वार्ता के सारांश और `-www` के उत्तर में सत्र का प्रकार, `HelloRetryRequest` और आरंभिक डेटा की स्थिति दिखाई देती है। QUIC में परिवहन स्तर का `Retry` अलग दिखता है।

दोनों आदेशों में `-state` देने पर मानक त्रुटि धारा में वार्ता की प्रगति, समय और सत्र के अंत में आँकड़े मिलते हैं। उदाहरण के लिए ऊपर के ग्राहक आदेश में `-state 2>session.log` जोड़ें। उत्तर मानक आउटपुट पर रहेगा और विवरण फ़ाइल में जाएगा। `-quiet` के साथ भी स्पष्ट रूप से `-state` देने पर विवरण मिलता है। वार्ता विफल हो तो त्रुटि और उपलब्ध चेतावनी कोड दिखते हैं।

अंतिम विवरण में दोनों दिशाओं के डेटा की बाइट संख्या, टिकटों की संख्या और अंतिम टिकट की घोषित वैधता अवधि सेकंड में मिलती है। TLS के लिए कुंजी अद्यतन की गिनती और QUIC के लिए खोए पैकेट, जाँच पैकेट और उपलब्ध होने पर औसत राउंड ट्रिप समय दिखता है। टिकट की सामग्री और कुंजी का डेटा गोपनीय रहता है।

### दोनों पक्षों का प्रमाणीकरण और OCSP

सर्वर को ग्राहक का प्रमाणपत्र भी चाहिए तो उसके आदेश में `-Verify 1 -CAfile client-roots.pem` जोड़ें। ग्राहक में `-cert client.pem -key client.key` दें। ग्राहक प्रमाणपत्र में `clientAuth` और डिजिटल हस्ताक्षर की अनुमति होनी चाहिए। सर्वर का `-Verify` और ग्राहक का `-verify` मध्यवर्ती CA की अधिकतम संख्या तय करते हैं। बड़े और छोटे अक्षर महत्वपूर्ण हैं।

सर्वर के पास वर्तमान DER OCSP उत्तर हो तो `-status_file server-status.der` जोड़ें। ग्राहक में `-status` जोड़ने पर वह वैध उत्तर अनिवार्य करता है। उत्तर का प्रमाणपत्र, जारीकर्ता, हस्ताक्षर और वैधता अवधि जाँचें। फ़ाइल किसी OCSP सेवा से पहले प्राप्त करें। स्थानीय CA के उदाहरण में OCSP सेवा अलग से लगानी होगी।

## 8. PKCS#12 में पहचान रखना

`password.txt` में 1 से 63 मुद्रणीय ASCII वर्णों की एक निजी पंक्ति रखें। फ़ाइल को केवल अपने खाते के लिए पठनीय बनाएँ। निर्यात के लिए RSA-2048, ECDSA P-256, ECDSA P-384 या Ed25519 की एक निजी कुंजी और उससे मेल खाता प्रमाणपत्र दें। कुंजी को बिना एन्क्रिप्शन के PEM में रखें। PKCS#8, RSA के लिए PKCS#1 और EC के लिए SEC1 स्वीकार किए जाते हैं।

```text
bhash-openssl pkcs12 -export -inkey server.key -in server.pem -certfile root.pem -out server.p12 -passout file:password.txt
bhash-openssl pkcs12 -in server.p12 -passin file:password.txt -nokeys -clcerts -out leaf.pem
bhash-openssl pkcs12 -in server.p12 -passin file:password.txt -nokeys -cacerts -out roots.pem
bhash-openssl pkcs12 -in server.p12 -passin file:password.txt -nocerts -noenc -out extracted.key
```

अंतिम आदेश निजी कुंजी बिना एन्क्रिप्शन के लिखता है। EC और Ed25519 कुंजियाँ PKCS#8 में `PRIVATE KEY` शीर्षक के साथ निकलती हैं। RSA कुंजी PKCS#1 में `RSA PRIVATE KEY` शीर्षक के साथ निकलती है। केवल प्रमाणपत्र चाहिए तो `-nokeys` रखें। `-noenc` के साथ बिना चयन विकल्प के पूरी पहचान एक PEM में निकलती है। केवल कुंजी का संग्रह बनाने के लिए निर्यात में `-in` और `-certfile` दोनों छोड़ दें।

```text
bhash-openssl pkcs12 -export -chain -inkey server.key -in issued.pem -untrusted issuer.pem -CAfile root.pem -out chain.p12 -passout file:password.txt
bhash-openssl req -new -key server.p12 -passin file:password.txt -subj /CN=example.test -out renewed.csr
```

`-chain` विश्वास आधार तक मार्ग बनाता है। इस मार्ग में चारों प्रकार की कुंजियों वाले प्रमाणपत्र मिलाकर रख सकते हैं। `-untrusted` से संभावित मध्यवर्ती CA दें। `-certfile` से PEM प्रमाणपत्र सीधे जोड़ सकते हैं। `req`, `x509 -req`, `crl` और `ca -gencrl` में `-passin` के साथ PKCS#12 कुंजी भी पढ़ सकते हैं।

एक PFX या PEM इनपुट 64 KiB से छोटा रखें। कुल 32 अलग प्रमाणपत्र और 60,000 DER बाइट की सीमा है। निर्यात PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC और SHA-256 MAC के लिए 100,000 पुनरावृत्तियाँ उपयोग करता है।

### विश्वास स्रोत

`-CAfile` और `-CApath` साथ देने पर दोनों में खोज होती है। हैश निर्देशिका तैयार करने के लिए अलग OpenSSL उपयोगिता से `openssl rehash ca-directory` चलाएँ। PKCS#12 में स्पष्ट स्रोत देने से सिस्टम के डिफ़ॉल्ट बदल जाते हैं। Linux में सिस्टम CA बंडल और `/etc/ssl/certs` उपयोग होते हैं। Windows में उपयोगकर्ता और मशीन के `ROOT` तथा `Disallowed` भंडार देखे जाते हैं। `SSL_CERT_FILE` और `SSL_CERT_DIR` से PEM स्रोत चुन सकते हैं। निर्देशिकाएँ Linux में कोलन और Windows में अर्धविराम से अलग करें।

## 9. पासवर्ड से फ़ाइल कूटबद्ध करना

निजी फ़ाइल `plaintext.txt` से शुरू करें। `-pass` छोड़ने पर प्रोग्राम पासवर्ड पूछता है। कूटलेखन के समय पुष्टि भी माँगता है। स्क्रिप्ट में `-pass file:password.txt` से पहली पंक्ति पढ़ी जाती है।

```text
bhash-openssl enc -aes-256-gcm -in plaintext.txt -out encrypted.gcm -pass file:password.txt
bhash-openssl enc -d -aes-256-gcm -in encrypted.gcm -out recovered.txt -pass file:password.txt
```

GCM में फ़ाइल की प्रामाणिकता भी जाँची जाती है। गलत पासवर्ड या बदले डेटा पर आउटपुट नहीं लिखा जाता। `BHGCM001` प्रारूप में 40 बाइट का हेडर, कूटपाठ और 16 बाइट का टैग है। PBKDF2-HMAC-SHA256 का डिफ़ॉल्ट 600,000 है। `-iter` में 1 से 1,000,000 तक मान दें। खोलते समय संख्या फ़ाइल से मिलती है। स्पष्ट मान दिया हो तो वह भी मेल खाए। यह Bhash प्रारूप है। OpenSSL का `enc` GCM नहीं पढ़ता।

```text
bhash-openssl enc -aes-256-cbc -salt -in plaintext.txt -out encrypted.bin -pass file:password.txt
bhash-openssl enc -d -aes-256-cbc -in encrypted.bin -out opened.txt -pass file:password.txt
```

CBC में 8 बाइट का सॉल्ट और PBKDF2-HMAC-SHA256 की 10,000 पुनरावृत्तियाँ डिफ़ॉल्ट हैं। कस्टम `-iter` दोनों तरफ समान रखें। OpenSSL में `enc -aes-256-cbc -pbkdf2` के साथ वही संख्या दें। CBC में प्रामाणिकता की जाँच नहीं होती। दोनों प्रोग्रामों के बीच प्रमाणित कूटलेखन के लिए CMS उपयोग करें।

## 10. CMS से संदेश भेजना और जाँचना

### प्राप्तकर्ता के लिए कूटलेखन

`message.bin` अधिकतम 8 MiB की फ़ाइल रखें। प्राप्तकर्ता के लिए RSA-2048, P-256 या P-384 का विश्वसनीय PEM प्रमाणपत्र लें। एक संदेश में इन तीनों प्रकार की कुंजियों वाले प्राप्तकर्ता साथ रख सकते हैं। यदि कुंजी उपयोग दर्ज है तो RSA के लिए `keyEncipherment` और EC के लिए `keyAgreement` चाहिए। प्राप्तकर्ता के पास संबंधित निजी कुंजी रहे।

```text
bhash-openssl cms -encrypt -binary -aes-256-gcm -recip alice.pem -recip bob.pem -in message.bin -outform SMIME -out message.p7m
bhash-openssl cms -decrypt -binary -inform SMIME -recip bob.pem -inkey bob.key -in message.p7m -out opened.bin
```

32 प्राप्तकर्ताओं तक `-recip` दोहराएँ। खोलने में `-recip` वैकल्पिक है। केवल `-inkey` देने पर प्रोग्राम सही प्राप्तकर्ता खोजता है। DER डिफ़ॉल्ट है। `PEM` और `SMIME` भी उपलब्ध हैं। `-binary` मूल बाइट सुरक्षित रखता है। आउटपुट टैग की सफल जाँच के बाद ही मिलता है।

RSA में Bhash OAEP, SHA-256 और MGF1-SHA256 भेजता है। OpenSSL से यही रूप भेजने के लिए प्राप्तकर्ता के बाद `-keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -keyopt rsa_mgf1_md:sha256` जोड़ें। Bhash RSA PKCS#1 v1.5 से लिपटी कुंजी भी पढ़ता है।

हर EC प्राप्तकर्ता के लिए नई अस्थायी ECDH कुंजी बनती है। X9.63 से P-256 के लिए SHA-256 और P-384 के लिए SHA-384 का उपयोग करके आवरण कुंजी बनती है। इस कुंजी से AES-256 के माध्यम से संदेश की कुंजी लपेटी जाती है। OpenSSL में P-384 के लिए `-recip` के बाद `-keyopt ecdh_kdf_md:sha384` दे सकते हैं। खोलते समय EC की निजी कुंजी PKCS#8 या SEC1 PEM में दें।

### साझा कुंजी का विकल्प

```text
bhash-openssl rand -hex -out kek.hex 32
bhash-openssl cms -encrypt -binary -aes-256-gcm -secretkey file:kek.hex -secretkeyid 01 -in message.bin -outform DER -out wrapped.der
bhash-openssl cms -decrypt -binary -inform DER -secretkey file:kek.hex -secretkeyid 01 -in wrapped.der -out restored.bin
```

`kek.hex` में 64 हेक्स अंक हैं। `01` कुंजी की पहचान है। खोलते समय पहचान देने पर उसका मिलान आवश्यक है। साझा कुंजी सुरक्षित माध्यम से अलग भेजें।

### हस्ताक्षर और विश्वास की जाँच

```text
bhash-openssl cms -sign -binary -signer signer.pem -inkey signer.key -in message.bin -outform PEM -out signature.pem
bhash-openssl cms -verify -binary -CAfile root.pem -inform PEM -in signature.pem -content message.bin -out verified.bin
```

डिफ़ॉल्ट रूप में हस्ताक्षर अलग रहता है। DER या PEM में अलग हस्ताक्षर जाँचने के लिए मूल फ़ाइल `-content` से दें। `-nodetach` से सामग्री भीतर रखें। अलग S/MIME हस्ताक्षर में मूल सामग्री पहले भाग में होती है। `-signer` और `-inkey` क्रम में दोहराकर 16 तक हस्ताक्षरकर्ता जोड़ें। `-certfile` से मध्यवर्ती प्रमाणपत्र दें। एक संदेश में RSA-2048, ECDSA P-256, ECDSA P-384 और Ed25519 के हस्ताक्षरकर्ता साथ रख सकते हैं। RSA में PKCS#1 v1.5 का उपयोग होता है। डिफ़ॉल्ट रूप में RSA और P-256 के लिए SHA-256, P-384 के लिए SHA-384 और Ed25519 के लिए SHA-512 से संदेश का सार बनता है। Ed25519 सीधे हस्ताक्षरित गुणों पर हस्ताक्षर करता है।

सभी हस्ताक्षरकर्ताओं के लिए एक ही सार चुनने हेतु `-md sha256`, `-md sha384` या `-md sha512` दें। यदि किसी की कुंजी Ed25519 है तो OpenSSL 3.5 में हस्ताक्षर करते समय `-md sha512` दें और हस्ताक्षरित गुण रखें। RSA और ECDSA के लिए `-noattr` से सीधे सामग्री पर हस्ताक्षर भी कर सकते हैं।

हर हस्ताक्षर और श्रृंखला की जाँच होती है। `-noverify` केवल हस्ताक्षर जाँचता है और प्रमाणपत्र का विश्वास छोड़ देता है। सामान्य उपयोग में विश्वसनीय मूल प्रमाणपत्र दें। `-CRLfile lists.pem -crl_check` सभी हस्ताक्षरकर्ताओं की और `-crl_check_all` मध्यवर्ती CA की भी जाँच करता है। प्रत्येक गैर-मूल प्रमाणपत्र के लिए `-OCSPfile status.der` दोहरा सकते हैं। उत्तर वर्तमान, प्रमाणित और `nextUpdate` सहित होना चाहिए। CRL और OCSP साथ चुनने पर दोनों का सफल होना आवश्यक है।

## 11. समस्या का कारण कैसे खोजें

| लक्षण | पहला परीक्षण |
| --- | --- |
| फ़ाइल नहीं बनती | नया आउटपुट नाम दें। निर्देशिका की अनुमति और इनपुट का PEM या DER रूप देखें। |
| निजी कुंजी मेल नहीं खाती | `pkey -check -noout` चलाएँ। `pkey -pubout` और `x509 -pubkey -noout` के सार्वजनिक हिस्से मिलाएँ। |
| नाम की जाँच विफल | `x509 -noout -ext subjectAltName -in server.pem` चलाएँ। DNS नाम और IP के लिए अलग SAN प्रकार चाहिए। |
| श्रृंखला अधूरी | `verify` में `-untrusted` और सर्वर में `-cert_chain` जोड़ें। मूल प्रमाणपत्र सही `-CAfile` में रखें। |
| TLS वार्ता अटकती है | पोर्ट, सर्वर की `-naccept` सीमा और `-ign_eof` देखें। `-quiet` हटाकर दोनों पक्षों का विवरण पढ़ें। |
| अप्रत्याशित निरस्तीकरण त्रुटि | सूची का जारीकर्ता, वैधता और प्रत्येक गैर-मूल प्रमाणपत्र की कवरेज जाँचें। `verify` का कोड `2` निरस्तीकरण बताता है। |
| कूटलेखन खोलने में विफलता | पासवर्ड फ़ाइल, प्रारूप, कुंजी, पुनरावृत्ति संख्या और प्राप्तकर्ता की पहचान जाँचें। असफल आउटपुट उपयोग न करें। |

[मूल परियोजना निर्देश](README.md) · [Bhash प्रोग्रामर संदर्भ](API-HI.md) · [Linux उदाहरण और जाँच](tools/verify_pki.sh) · [Windows उदाहरण और जाँच](tools/verify-windows.ps1)
