"""Write ios/appstore/listing-1.5*.json and listing-mac-1.5*.json from the 1.3 files.

Applies docs/store/ASO-APPSTORE-2026-11.md: new name, subtitle and keyword sets, the new en-GB and es-MX
localisations, the English promotional text and description lead, and the 1.5 What's new. CJK keyword sets are
trimmed to Apple's 100-byte limit (the plan counted characters). Run once; edit the 1.5 files by hand afterwards.
Refuses to overwrite existing 1.5 files unless --force is given.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

D = Path(__file__).resolve().parent.parent / "ios" / "appstore"

META = {  # lang: (name, subtitle, iphone keywords, mac keywords or None for the iPhone set)
    "en": ("LocalGateKeys Password Manager", "Offline vault, 2FA & passkeys",
           "authenticator,generator,keeper,autofill,secure,private,local,otp,mfa,yubikey,safe,book,document,sync",
           "authenticator,generator,keeper,autofill,secure,private,local,otp,yubikey,safe,document,sync,login"),
    "en-GB": ("LocalGateKeys Password Manager", "Offline vault, 2FA & passkeys",
              "authenticator,generator,keeper,autofill,secure,private,local,otp,encrypted,yubikey,safe,book,backup",
              "authenticator,generator,keeper,autofill,secure,private,local,otp,encrypted,yubikey,safe,backup,login"),
    "es-MX": ("LocalGateKeys Contraseñas", "Administrador offline y 2FA",
              "gestor,claves,contraseña,autenticador,generador,bóveda,seguro,privado,passkeys,otp,cifrado,login", None),
    "de": ("LocalGateKeys Passwortmanager", "Offline-Tresor, 2FA, Passkeys",
           "Passwort,Passwörter,Manager,Authenticator,Generator,Autofill,sicher,verschlüsselt,YubiKey,OTP", None),
    "es": ("LocalGateKeys Contraseñas", "Gestor offline, 2FA y passkeys",
           "contraseña,claves,administrador,autenticador,generador,bóveda,seguro,privado,cifrado,otp,yubikey", None),
    "fr": ("LocalGateKeys Mots de passe", "Gestionnaire hors ligne, 2FA",
           "coffre,fort,authentificateur,générateur,clés,passkey,sécurisé,chiffré,identifiants,otp", None),
    "it": ("LocalGateKeys Gestore Password", "Offline, codici 2FA e passkey",
           "cassaforte,autenticatore,generatore,sicuro,privato,locale,cifrato,credenziali,otp,yubikey,manager", None),
    "nl": ("LocalGateKeys Wachtwoordkluis", "Offline, 2FA-codes en passkeys",
           "wachtwoordmanager,wachtwoord,manager,kluis,authenticator,generator,veilig,privé,lokaal,otp,yubikey", None),
    "pl": ("LocalGateKeys Menedżer haseł", "Offline, 2FA i klucze dostępu",
           "manager,hasło,hasła,sejf,uwierzytelniacz,generator,bezpieczny,lokalny,szyfrowany,otp,yubikey", None),
    "pt-BR": ("LocalGateKeys Cofre de Senhas", "Gerenciador offline com 2FA",
              "senha,passkey,chave,acesso,autenticador,gerador,seguro,privado,local,token,código,yubikey,login", None),
    "ja": ("LocalGateKeys パスワード管理", "オフライン保管庫・2段階認証・パスキー",
           "パスワード帳,二段階認証,認証アプリ,ワンタイム,自動入力,金庫,yubikey,otp",
           "ID管理,二段階認証,認証アプリ,ワンタイム,自動入力,金庫,yubikey,otp"),
    "ko": ("LocalGateKeys 비밀번호 관리자", "오프라인 보관함, 2단계 인증, 패스키",
           "패스워드,비번,인증앱,금고,생성기,OTP,자동완성,암호화,yubikey,동기화", None),
    "zh-Hans": ("LocalGateKeys 密码管理器", "离线保管库·双重验证·通行密钥",
                "密码本,账号,身份验证器,两步验证,动态码,自动填充,加密,保险箱,yubikey",
                "账号,身份验证器,两步验证,动态码,自动填充,加密,保险箱,登录,yubikey"),
    # Not in the ASO plan: keep the 1.3 name, subtitle and keywords, minus the rare "totp".
    "sv": (None, None, None, None),
    "nb": (None, None, None, None),
}

WHATS_NEW = {
    "en": ["Give this device a name, and give your other synced devices a nickname only you see",
           "Remove a device you still have without changing your sync password; a lost one asks for a new password",
           "Settings › Security shows your recovery words after your master password, and can make new ones",
           "Collections with the same name made on two devices are merged when they sync",
           "Smoother scrolling and faster moving of many items to a collection",
           "Now in Svenska and norsk bokmål",
           "Fixes and improvements"],
    "de": ["Geben Sie diesem Gerät einen Namen und Ihren anderen Geräten einen Spitznamen, den nur Sie sehen",
           "Entfernen Sie ein Gerät, das Sie noch haben, ohne Ihr Sync-Passwort zu ändern; für ein verlorenes wird ein neues Passwort verlangt",
           "Einstellungen › Sicherheit zeigt Ihre Wiederherstellungswörter nach dem Master-Passwort und erstellt neue",
           "Gleichnamige Sammlungen von zwei Geräten werden beim Sync zusammengeführt",
           "Flüssigeres Scrollen und schnelleres Verschieben vieler Einträge in eine Sammlung",
           "Jetzt auf Svenska und Norsk bokmål",
           "Fehlerbehebungen und Verbesserungen"],
    "es": ["Pon un nombre a este dispositivo y un apodo, que solo verás tú, a tus otros dispositivos",
           "Quita un dispositivo que aún tienes sin cambiar tu contraseña de sincronización; uno perdido pide una contraseña nueva",
           "Ajustes › Seguridad muestra tus palabras de recuperación tras la contraseña maestra y puede crear otras nuevas",
           "Las colecciones con el mismo nombre creadas en dos dispositivos se unen al sincronizar",
           "Desplazamiento más fluido y mover muchos elementos a una colección más rápido",
           "Ahora en svenska y norsk bokmål",
           "Correcciones y mejoras"],
    "fr": ["Donnez un nom à cet appareil, et à vos autres appareils un surnom que vous seul voyez",
           "Retirez un appareil que vous avez encore sans changer le mot de passe de synchronisation ; pour un appareil perdu, un nouveau mot de passe est demandé",
           "Réglages › Sécurité affiche vos mots de récupération après le mot de passe principal et peut en créer de nouveaux",
           "Les collections du même nom créées sur deux appareils sont fusionnées à la synchronisation",
           "Défilement plus fluide et déplacement plus rapide de nombreux éléments vers une collection",
           "Disponible en svenska et en norsk bokmål",
           "Corrections et améliorations"],
    "it": ["Dai un nome a questo dispositivo e agli altri dispositivi sincronizzati un soprannome che vedi solo tu",
           "Rimuovi un dispositivo che hai ancora senza cambiare la password di sincronizzazione; per uno perso viene chiesta una nuova password",
           "Impostazioni › Sicurezza mostra le parole di recupero dopo la password principale e può crearne di nuove",
           "Le raccolte con lo stesso nome create su due dispositivi vengono unite durante la sincronizzazione",
           "Scorrimento più fluido e spostamento più rapido di molti elementi in una raccolta",
           "Ora in svenska e norsk bokmål",
           "Correzioni e miglioramenti"],
    "nl": ["Geef dit apparaat een naam, en je andere apparaten een bijnaam die alleen jij ziet",
           "Verwijder een apparaat dat je nog hebt zonder je sync-wachtwoord te wijzigen; voor een verloren apparaat wordt een nieuw wachtwoord gevraagd",
           "Instellingen › Beveiliging toont je herstelwoorden na je hoofdwachtwoord en kan nieuwe maken",
           "Collecties met dezelfde naam van twee apparaten worden bij het synchroniseren samengevoegd",
           "Soepeler scrollen en sneller veel items naar een collectie verplaatsen",
           "Nu in het Svenska en Norsk bokmål",
           "Oplossingen en verbeteringen"],
    "pl": ["Nadaj nazwę temu urządzeniu, a innym urządzeniom pseudonim widoczny tylko dla Ciebie",
           "Usuń urządzenie, które nadal masz, bez zmiany hasła synchronizacji; dla zgubionego aplikacja poprosi o nowe hasło",
           "Ustawienia › Bezpieczeństwo pokazują słowa odzyskiwania po podaniu hasła głównego i mogą utworzyć nowe",
           "Kolekcje o tej samej nazwie utworzone na dwóch urządzeniach są łączone podczas synchronizacji",
           "Płynniejsze przewijanie i szybsze przenoszenie wielu elementów do kolekcji",
           "Teraz po szwedzku i norwesku (bokmål)",
           "Poprawki i ulepszenia"],
    "pt-BR": ["Dê um nome a este dispositivo e um apelido, que só você vê, aos seus outros dispositivos",
              "Remova um dispositivo que você ainda tem sem trocar a senha de sincronização; para um perdido, uma nova senha é pedida",
              "Ajustes › Segurança mostra suas palavras de recuperação após a senha mestra e pode criar novas",
              "Coleções com o mesmo nome criadas em dois dispositivos são unidas ao sincronizar",
              "Rolagem mais suave e mover muitos itens para uma coleção mais rápido",
              "Agora em svenska e norsk bokmål",
              "Correções e melhorias"],
    "ja": ["このデバイスに名前を付け、同期中の他のデバイスには自分だけに見えるニックネームを付けられます",
           "手元にあるデバイスは同期パスワードを変えずに削除できます。紛失したデバイスの場合は新しいパスワードを求めます",
           "設定 › セキュリティで、マスターパスワードの入力後に回復用の単語を表示し、新しく作成できます",
           "2台のデバイスで作った同じ名前のコレクションは、同期時にひとつにまとめられます",
           "スクロールがより滑らかに、多くの項目をコレクションへすばやく移動できます",
           "スウェーデン語とノルウェー語（ブークモール）に対応",
           "不具合の修正と改善"],
    "ko": ["이 기기에 이름을 붙이고, 동기화된 다른 기기에는 나만 보는 별명을 붙일 수 있습니다",
           "가지고 있는 기기는 동기화 암호를 바꾸지 않고 제거할 수 있습니다. 분실한 기기는 새 암호를 요청합니다",
           "설정 › 보안에서 마스터 암호 입력 후 복구 단어를 보고 새로 만들 수 있습니다",
           "두 기기에서 만든 같은 이름의 컬렉션은 동기화할 때 하나로 합쳐집니다",
           "더 부드러운 스크롤과 여러 항목을 컬렉션으로 더 빠르게 이동",
           "이제 스웨덴어와 노르웨이어(보크몰) 지원",
           "버그 수정 및 개선"],
    "zh-Hans": ["为这台设备命名，并为其他已同步的设备设置只有你能看到的昵称",
                "移除仍在手边的设备时无需更改同步密码；移除丢失的设备时会要求设置新密码",
                "“设置 › 安全”在输入主密码后显示恢复词，并可生成新的恢复词",
                "两台设备上创建的同名集合会在同步时合并",
                "滚动更流畅，将大量项目移到集合更快",
                "新增瑞典语和挪威语（书面挪威语）",
                "问题修复与改进"],
    "sv": ["Ge den här enheten ett namn, och dina andra synkade enheter ett smeknamn som bara du ser",
           "Ta bort en enhet du fortfarande har utan att byta synklösenord; för en förlorad enhet krävs ett nytt lösenord",
           "Inställningar › Säkerhet visar dina återställningsord efter huvudlösenordet och kan skapa nya",
           "Samlingar med samma namn från två enheter slås ihop när de synkas",
           "Mjukare rullning och snabbare flytt av många objekt till en samling",
           "Nu på svenska och norska (bokmål)",
           "Korrigeringar och förbättringar"],
    "nb": ["Gi denne enheten et navn, og de andre synkroniserte enhetene et kallenavn bare du ser",
           "Fjern en enhet du fortsatt har uten å bytte synkpassord; for en mistet enhet kreves et nytt passord",
           "Innstillinger › Sikkerhet viser gjenopprettingsordene etter hovedpassordet og kan lage nye",
           "Samlinger med samme navn fra to enheter slås sammen når de synkroniseres",
           "Jevnere rulling og raskere flytting av mange elementer til en samling",
           "Nå på svensk og norsk bokmål",
           "Feilrettinger og forbedringer"],
}
WHATS_NEW["en-GB"] = WHATS_NEW["en"]
WHATS_NEW["es-MX"] = WHATS_NEW["es"]

PROMO = {
    "en": ("No account, no cloud, no subscription. Passwords, passkeys and 2FA codes stay in an encrypted vault on your "
           "devices. Try it free, then pay once for Pro."),
    "mac-en": ("No account, no cloud, no subscription. Passwords, passkeys and 2FA codes stay in an encrypted vault on "
               "your Mac. Try it free, then pay once for Pro."),
}

LEAD_IPHONE = (
    "LocalGateKeys is an offline password manager with no subscription and no cloud account. Your passwords, passkeys, "
    "2FA codes and documents stay in an encrypted vault on your iPhone. It syncs with your Mac, Windows PC and Android "
    "phone over your own Wi-Fi or a folder you choose.\n\n"
    "WHY PEOPLE SWITCH\n"
    "• Your vault never leaves your devices: no LocalGateKeys account and no server of ours holding your passwords\n"
    "• Pay once: Pro is a one-time purchase, and every update is free\n"
    "• One app for passwords, passkeys and 2FA codes, instead of a password manager plus an authenticator\n"
    "• Bring everything over from Bitwarden, 1Password, KeePass, Apple Passwords and other apps\n"
    "• Emergency access: split your recovery phrase among people you trust, with no account and no server\n\n"
    "The vault is encrypted on the device (Argon2id and AES-256-GCM) and unlocked with Face ID or Touch ID.")
LEAD_MAC = (LEAD_IPHONE.replace("on your iPhone. It syncs with your Mac,", "on your Mac. It syncs with your iPhone,")
            .replace("unlocked with Face ID or Touch ID", "unlocked with your master password or Touch ID"))

# Mac What's new: the iPhone list without the recovery-words line (that change is iPhone and iPad only).
MAC_DROP = 2


def bullets(items: list[str]) -> str:
    return "\n".join("• " + s for s in items)


def src(prefix: str, lang: str) -> dict:
    base = {"en-GB": "en", "es-MX": "es"}.get(lang, lang)
    name = f"{prefix}-1.3.json" if base == "en" else f"{prefix}-1.3.{base}.json"
    return json.loads((D / name).read_text(encoding="utf-8"))


def out(prefix: str, lang: str, data: dict) -> None:
    name = f"{prefix}-1.5.json" if lang == "en" else f"{prefix}-1.5.{lang}.json"
    (D / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def drop_totp(kw: str) -> str:
    return ",".join(w for w in kw.split(",") if w.lower() != "totp")


def targets() -> list[Path]:
    return [D / (f"{prefix}-1.5.json" if lang == "en" else f"{prefix}-1.5.{lang}.json")
            for lang in META for prefix in ("listing", "listing-mac")]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true",
                        help="overwrite existing 1.5 listings (they are edited by hand after generation)")
    args = parser.parse_args(argv)
    existing = [p.name for p in targets() if p.exists()]
    if existing and not args.force:
        raise SystemExit(f"Refusing to overwrite {len(existing)} existing 1.5 listing(s) such as {existing[0]}: "
                         "they may hold hand edits. Pass --force to regenerate them from the 1.3 files.")
    for lang, (name, subtitle, kw, mac_kw) in META.items():
        phone = src("listing", lang)
        mac = src("listing-mac", lang)
        english = lang in ("en", "en-GB")
        if name:
            phone["name"], phone["subtitle"], phone["keywords"] = name, subtitle, kw
            mac["keywords"] = mac_kw or kw
        else:
            phone["keywords"] = drop_totp(phone["keywords"])
            mac["keywords"] = drop_totp(mac["keywords"])
        if english:
            phone["promotionalText"] = PROMO["en"]
            mac["promotionalText"] = PROMO["mac-en"]
            rest = phone["description"].split("\n\n", 1)[1]
            phone["description"] = LEAD_IPHONE + "\n\n" + rest
            rest = mac["description"].split("\n\n", 1)[1]
            mac["description"] = LEAD_MAC + "\n\n" + rest
        wn = WHATS_NEW[lang]
        phone["whatsNew"] = bullets(wn)
        mac["whatsNew"] = bullets(wn[:MAC_DROP] + wn[MAC_DROP + 1:])
        for d in (phone, mac):
            for k, lim in (("name", 30), ("subtitle", 30), ("promotionalText", 170), ("description", 4000), ("whatsNew", 4000)):
                if k in d and len(d[k]) > lim:
                    raise SystemExit(f"{lang}: {k} is {len(d[k])} characters, the limit is {lim}")
            if len(d["keywords"].encode()) > 100:
                raise SystemExit(f"{lang}: keywords are {len(d['keywords'].encode())} bytes, the limit is 100")
        out("listing", lang, phone)
        out("listing-mac", lang, mac)
        print(lang, "ok", len(phone["keywords"].encode()), len(mac["keywords"].encode()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
