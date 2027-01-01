import java.util.HexFormat;
import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithID;
import org.bouncycastle.crypto.signers.SM2Signer;

// Only public data crosses the process boundary. Requires JDK 17+.
public class VerifySM2 {
    public static void main(String[] args) throws Exception {
        HexFormat hex = HexFormat.of();
        X9ECParameters curve = GMNamedCurves.getByName("sm2p256v1");
        ECPublicKeyParameters key = new ECPublicKeyParameters(
            curve.getCurve().decodePoint(hex.parseHex("04" + args[0])),
            new ECDomainParameters(curve));
        SM2Signer verifier = new SM2Signer();
        verifier.init(false, new ParametersWithID(key, hex.parseHex(args[1])));
        byte[] message = hex.parseHex(args[2]);
        verifier.update(message, 0, message.length);
        if (!verifier.verifySignature(hex.parseHex(args[3]))) {
            System.exit(1);
        }
    }
}
