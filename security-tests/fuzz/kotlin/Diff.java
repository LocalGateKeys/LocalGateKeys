// Differential/robustness harness for android/lgk-core: runs one Kotlin parser over a batch of inputs.
// Batch file: repeated [u32 big-endian length][bytes]. Output: one line per input,
//   OK<TAB>summary   or   ERR<TAB>ExceptionClass<TAB>first lgk frame<TAB>micros
// The Python driver (diff.py) builds the batches, runs the desktop parser on the same bytes and compares.
import app.localgatekeys.core.backup.BackupHeader;
import app.localgatekeys.core.backup.PhoneBackupFormat;
import app.localgatekeys.core.group.ViewFile;
import app.localgatekeys.core.group.ViewHeader;
import app.localgatekeys.core.json.CanonicalJson;
import app.localgatekeys.core.json.Dialect;
import app.localgatekeys.core.json.JsonValue;
import app.localgatekeys.core.keyring.KeyringParse;
import app.localgatekeys.core.lan.LanMessages;
import app.localgatekeys.core.lan.LanTransport;
import app.localgatekeys.core.lan.PairingOffer;
import app.localgatekeys.core.lan.SessionHello;
import app.localgatekeys.core.share.Share;
import app.localgatekeys.core.share.ShareHeader;
import app.localgatekeys.core.sync.Removal;
import app.localgatekeys.core.sync.RemovalNotice;
import app.localgatekeys.core.totp.Totp;
import app.localgatekeys.core.totp.TotpConfig;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.HexFormat;

public class Diff {
    static String run(String target, byte[] d) throws Exception {
        switch (target) {
            case "json": {
                JsonValue v = CanonicalJson.INSTANCE.parse(d);
                return HexFormat.of().formatHex(CanonicalJson.INSTANCE.encode(v, Dialect.UTF8));
            }
            case "otpauth": {
                TotpConfig c = Totp.INSTANCE.parseOtpauthUri(new String(d, StandardCharsets.UTF_8));
                return c.getSecret() + "|" + c.getAlgorithm() + "|" + c.getDigits() + "|" + c.getPeriod();
            }
            case "lanmsg": {
                LanMessages.INSTANCE.parse(d);
                return "ok";
            }
            case "share": {
                ShareHeader h = Share.INSTANCE.readHeader(d);
                return h.getId() + "|" + h.getSender();
            }
            case "removal": {
                RemovalNotice n = Removal.INSTANCE.parseNotice(d).getFirst();
                return n.getGroupId() + "|" + n.getDeviceId() + "|" + n.getEpoch() + "|" + n.getSigner() + "|" + n.getIssuedAt();
            }
            case "keyring": {
                JsonValue k = KeyringParse.INSTANCE.parse(d, false);
                KeyringParse.INSTANCE.verifyStructure(k, false);
                return "ok";
            }
            case "view": {
                ViewHeader h = ViewFile.INSTANCE.decodeHeader(d);
                return h.getGroupId() + "|" + h.getDeviceId() + "|" + h.getEpoch() + "|" + h.getCounter() + "|" + h.getWrittenAt()
                        + "|" + h.getVaultGeneration();
            }
            case "hello": {
                SessionHello h = SessionHello.Companion.parse(d, LanTransport.PLAIN_HELLO_VERSION);
                return h.getGroupId() + "|" + h.getDeviceId() + "|" + h.getCounter() + "|" + h.getVersion();
            }
            case "pairqr": {
                PairingOffer o = PairingOffer.Companion.parseQr(new String(d, StandardCharsets.UTF_8));
                return o.getOfferId() + "|" + o.getGroupId() + "|" + o.getInviterDeviceId() + "|" + o.getVersion();
            }
            case "phone": {
                BackupHeader h = PhoneBackupFormat.INSTANCE.inspect(d);
                return h.getPlatform() + "|" + h.getCreatedAt() + "|" + h.getVersion();
            }
            default:
                throw new IllegalStateException("unknown target " + target);
        }
    }

    static String frame(Throwable t) {
        for (StackTraceElement e : t.getStackTrace()) {
            if (e.getClassName().startsWith("app.localgatekeys")) return e.getFileName() + ":" + e.getLineNumber();
        }
        return "-";
    }

    public static void main(String[] args) throws Exception {
        String target = args[0];
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(Paths.get(args[1]))));
             PrintWriter out = new PrintWriter(new BufferedWriter(new OutputStreamWriter(
                     Files.newOutputStream(Paths.get(args[2])), StandardCharsets.UTF_8)))) {
            while (in.available() > 0) {
                int n = in.readInt();
                byte[] d = new byte[n];
                in.readFully(d);
                long t0 = System.nanoTime();
                String line;
                try {
                    String s = run(target, d);
                    // hex of the UTF-8 summary (an unpaired surrogate becomes '?'), so no value can break the line
                    line = "OK\t" + HexFormat.of().formatHex(s.getBytes(StandardCharsets.UTF_8));
                } catch (Throwable t) {
                    line = "ERR\t" + t.getClass().getName() + "\t" + frame(t);
                }
                long us = (System.nanoTime() - t0) / 1000;
                out.println(line + "\t" + us);
            }
        }
    }
}
