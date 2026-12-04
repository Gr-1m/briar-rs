import java.util.HexFormat;
import java.security.KeyFactory;
import javax.crypto.KeyAgreement;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.math.BigInteger;

/**
 * Independent Java implementation of the Bramble framing/BLAKE2b operations
 * used by BQP commitment and contact-exchange key derivation.
 *
 * This intentionally does not depend on the project's Rust code or on
 * Bouncy Castle; it is a cross-implementation check of labels and framing.
 */
public final class BriarVectors {
    private static final long[] IV = {
        0x6a09e667f3bcc908L, 0xbb67ae8584caa73bL,
        0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1L,
        0x510e527fade682d1L, 0x9b05688c2b3e6c1fL,
        0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L
    };

    private static final int[][] SIGMA = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
        {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
        {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
        {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
        {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},
        {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},
        {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
        {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
        {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0},
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
        {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3}
    };

    private final long[] h = IV.clone();
    private final byte[] block = new byte[128];
    private int blockLength;
    private long counterLow;
    private long counterHigh;

    private BriarVectors(byte[] key) {
        if (key != null) {
            if (key.length != 32) throw new IllegalArgumentException();
            h[0] ^= 0x01012020L; // digest 32, key 32, fanout 1, depth 1
            System.arraycopy(key, 0, block, 0, 32);
            blockLength = 128;
            counterLow += 128;
            compress(false);
            blockLength = 0;
        } else {
            h[0] ^= 0x01010020L;
        }
    }

    public static byte[] blake2b256(byte[] key, byte[] input) {
        BriarVectors d = new BriarVectors(key);
        d.update(input, 0, input.length);
        return d.finish();
    }

    private void update(byte[] input, int offset, int length) {
        while (length > 0) {
            if (blockLength == 128) {
                counterLow += 128;
                compress(false);
                blockLength = 0;
            }
            int take = Math.min(length, 128 - blockLength);
            System.arraycopy(input, offset, block, blockLength, take);
            blockLength += take;
            offset += take;
            length -= take;
        }
    }

    private byte[] finish() {
        counterLow += blockLength;
        for (int i = blockLength; i < 128; i++) block[i] = 0;
        compress(true);
        byte[] out = new byte[32];
        for (int i = 0; i < 4; i++) {
            long word = h[i];
            for (int b = 0; b < 8; b++) {
                out[i * 8 + b] = (byte) (word >>> (8 * b));
            }
        }
        return out;
    }

    private static long load64(byte[] in, int offset) {
        long value = 0;
        for (int i = 0; i < 8; i++) {
            value |= ((long) (in[offset + i] & 0xff)) << (8 * i);
        }
        return value;
    }

    private static void store64(byte[] out, int offset, long value) {
        for (int i = 0; i < 8; i++) out[offset + i] = (byte) (value >>> (8 * i));
    }

    private static long rotr(long value, int bits) {
        return (value >>> bits) | (value << (64 - bits));
    }

    private static void g(long[] v, int a, int b, int c, int d, long x, long y) {
        v[a] = v[a] + v[b] + x;
        v[d] = rotr(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = rotr(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = rotr(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = rotr(v[b] ^ v[c], 63);
    }

    private void compress(boolean last) {
        long[] m = new long[16];
        for (int i = 0; i < 16; i++) m[i] = load64(block, i * 8);
        long[] v = new long[16];
        System.arraycopy(h, 0, v, 0, 8);
        System.arraycopy(IV, 0, v, 8, 8);
        v[12] ^= counterLow;
        v[13] ^= counterHigh;
        if (last) v[14] ^= -1L;
        for (int round = 0; round < 12; round++) {
            int[] s = SIGMA[round];
            g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
    }

    private static byte[] framed(String label, byte[][] inputs) {
        byte[] labelBytes = label.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int size = 4 + labelBytes.length;
        for (byte[] input : inputs) size += 4 + input.length;
        byte[] out = new byte[size];
        int offset = 0;
        offset = put(out, offset, labelBytes);
        for (byte[] input : inputs) offset = put(out, offset, input);
        return out;
    }

    private static int put(byte[] out, int offset, byte[] bytes) {
        out[offset++] = (byte) (bytes.length >>> 24);
        out[offset++] = (byte) (bytes.length >>> 16);
        out[offset++] = (byte) (bytes.length >>> 8);
        out[offset++] = (byte) bytes.length;
        System.arraycopy(bytes, 0, out, offset, bytes.length);
        return offset + bytes.length;
    }

    private static byte[] hash(String label, byte[][] inputs) {
        return blake2b256(null, framed(label, inputs));
    }

    private static byte[] mac(String label, byte[] key, byte[][] inputs) {
        return blake2b256(key, framed(label, inputs));
    }

    private static byte[] fill(int value, int length) {
        byte[] out = new byte[length];
        java.util.Arrays.fill(out, (byte) value);
        return out;
    }

    private static String hex(byte[] bytes, int length) {
        return HexFormat.of().formatHex(bytes, 0, length);
    }

    private static byte[] x25519Secret(byte[] scalar, byte[] peer) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("X25519");
        PrivateKey privateKey = factory.generatePrivate(
                new XECPrivateKeySpec(NamedParameterSpec.X25519, scalar));
        byte[] reversed = peer.clone();
        for (int left = 0, right = reversed.length - 1; left < right; left++, right--) {
            byte swap = reversed[left];
            reversed[left] = reversed[right];
            reversed[right] = swap;
        }
        PublicKey publicKey = factory.generatePublic(
                new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, reversed)));
        KeyAgreement agreement = KeyAgreement.getInstance("X25519");
        agreement.init(privateKey);
        agreement.doPhase(publicKey, true);
        return agreement.generateSecret();
    }

    private static byte[] concat(byte[]... values) {
        int size = 0;
        for (byte[] value : values) size += value.length;
        byte[] out = new byte[size];
        int offset = 0;
        for (byte[] value : values) {
            System.arraycopy(value, 0, out, offset, value.length);
            offset += value.length;
        }
        return out;
    }

    private static byte[] bhpMaster(boolean alice) throws Exception {
        byte[] aliceStaticSecret = fill(0x01, 32);
        byte[] aliceEphSecret = fill(0x02, 32);
        byte[] bobStaticSecret = fill(0x03, 32);
        byte[] bobEphSecret = fill(0x04, 32);
        byte[] aliceStaticPublic = HexFormat.of().parseHex(
                "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209");
        byte[] aliceEphPublic = HexFormat.of().parseHex(
                "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59");
        byte[] bobStaticPublic = HexFormat.of().parseHex(
                "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22");
        byte[] bobEphPublic = HexFormat.of().parseHex(
                "ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b");

        byte[] ee, se, es;
        byte[] inputs;
        if (alice) {
            ee = x25519Secret(aliceEphSecret, bobEphPublic);
            se = x25519Secret(aliceStaticSecret, bobEphPublic);
            es = x25519Secret(aliceEphSecret, bobStaticPublic);
            inputs = concat(aliceStaticPublic, bobStaticPublic, aliceEphPublic, bobEphPublic);
        } else {
            ee = x25519Secret(bobEphSecret, aliceEphPublic);
            se = x25519Secret(bobStaticSecret, aliceEphPublic);
            es = x25519Secret(bobEphSecret, aliceStaticPublic);
            inputs = concat(aliceStaticPublic, bobStaticPublic, aliceEphPublic, bobEphPublic);
        }
        byte[] second = alice ? se : es;
        byte[] third = alice ? es : se;
        return hash("org.briarproject.bramble.handshake/MASTER_KEY_0_1",
                new byte[][]{ee, second, third, aliceStaticPublic, bobStaticPublic,
                        aliceEphPublic, bobEphPublic});
    }

    public static void main(String[] args) {
        byte[] publicKey = fill(0x11, 32);
        byte[] master = fill(0x22, 32);
        byte[] shared = fill(0x33, 32);
        byte[] alicePublic = fill(0x44, 32);
        byte[] bobPublic = fill(0x55, 32);
        byte[] alicePayload = fill(0xAA, 3);
        byte[] bobPayload = fill(0xBB, 5);
        byte[] version = {1};

        byte[] commitment = hash("org.briarproject.bramble.keyagreement/COMMIT",
                new byte[][]{publicKey});
        byte[] header = mac("org.briarproject.bramble.contact/ALICE_HEADER_KEY", master,
                new byte[][]{version});
        byte[] nonce = mac("org.briarproject.bramble.contact/ALICE_NONCE", master,
                new byte[][]{version});
        byte[] confirmationKey = mac("org.briarproject.bramble.keyagreement/CONFIRMATION_KEY",
                shared, new byte[][]{});
        byte[] confirmation = mac("org.briarproject.bramble.keyagreement/CONFIRMATION_MAC",
                confirmationKey,
                new byte[][]{alicePayload, alicePublic, bobPayload, bobPublic});

        System.out.println("commitment=" + hex(commitment, 16));
        System.out.println("header=" + hex(header, 32));
        System.out.println("nonce=" + hex(nonce, 32));
        System.out.println("confirmation=" + hex(confirmation, 32));
        try {
            System.out.println("bhp_alice=" + hex(bhpMaster(true), 32));
            System.out.println("bhp_bob=" + hex(bhpMaster(false), 32));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
