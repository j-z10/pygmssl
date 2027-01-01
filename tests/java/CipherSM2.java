import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.HexFormat;
import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.params.*;
import cn.hutool.crypto.asymmetric.KeyType;
import cn.hutool.crypto.asymmetric.SM2;

// Test fixture only. A fresh disposable key is supplied via stdin, never command arguments.
public class CipherSM2 {
    public static void main(String[] args) throws Exception {
        HexFormat hex = HexFormat.of();
        var params = new ECDomainParameters(GMNamedCurves.getByName("sm2p256v1"));
        var priv = new ECPrivateKeyParameters(new BigInteger(1, System.in.readNBytes(32)), params);
        var pub = new ECPublicKeyParameters(params.getCurve().decodePoint(hex.parseHex("04" + args[0])), params);
        var mode = SM2Engine.Mode.valueOf(args[1]);
        byte[] input = hex.parseHex(args[2]);
        byte[] clear, encrypted;
        if (args[3].equals("hutool")) {
            SM2 sm2 = new SM2(priv, pub);
            sm2.setMode(mode);
            clear = sm2.decrypt(input, KeyType.PrivateKey);
            encrypted = sm2.encrypt(clear, KeyType.PublicKey);
        } else {
            SM2Engine engine = new SM2Engine(mode);
            engine.init(false, priv);
            clear = engine.processBlock(input, 0, input.length);
            engine.init(true, new ParametersWithRandom(pub, new SecureRandom()));
            encrypted = engine.processBlock(clear, 0, clear.length);
        }
        System.out.println(hex.formatHex(encrypted));
    }
}
