import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.util.*;

/**
 * TWILL v0.13.0.0 reference port to Java (single file, no dependencies).
 *
 * 128-bit block, 256-bit key, 16-round SPN over GF(2^8) (poly 0x11D).
 * Dynamic per-round S-boxes (HMAC-SHA256 -> SHA256 derived), dynamic byte
 * permutation from 576 Latin squares + post-permutation, 16x16 Cauchy MDS.
 * AEAD: SIV (HMAC-SHA256 tag) + CTR.
 */
public final class TWILL {
    public static final int ROUNDS = 16, STIR = 6;

    private static final int[] S0 = hex("5A53F299AA9431D89AF4FFB9C1611DF3B289B350647EAD740140A5B86F0756837A9185E1861A71B63F0AA05F7FBF8BCCE909C5C72B0C51A2E83BF0DE68A6AE6DC6AB6547B71B9D1E34008AA9117D1CBE8C323E44B1EDC08F5CBAB439FA10CF58C913BDEF67F718A45E4D27698D98CE823503EABBD5DA048E0DC4A8D1FC469721E4AC6616C34F20D6E03D76785737EC905B491512062A19145DF6234593EB48D91F0E42417005A317F933AFC8FDE29C2D43292E81636B952CFEC2A1384C0F252455592279CB6ED04BBC2630E6F5CAD73A3C360B2F6CEEF1F8E380CD87B0545208A77796DD4ADFD2D4D37B629273846088DB9F9B6AE5FBB502E74EDC727C9E7528");
    private static final int[] S1 = hex("02B9BA9F0F348C7A28DCCD79C0F06043BB5A0B7157B5D5FF7DBCED6949CF9505AAFD09A0674F1590235335656E25D7EF9AAF509E3EF72C4D4538471F5C99F84BF662C78F770326DDB33C1A97012AB6CCCEE76C9C6822A363D68B91CB7E042E0066FB1C3DD95B29441DF3179BF4410A8ECAD242E3DA5ED1BF5652D3B02DF155BDB27359A4877475E94AA9A7A624B1AE8A6AE60DB83B064C1BB776AB8D80B4F272E284EED4C66D399D89A56BC59336FC88DBC83A70134E085F2F195DECE4D812FA16FE980E64DEA83FE17FAC921E966F14C18358611182C378A2F9857BC20CD0E8AD0794203037A1EB54E04632217CE52B86BEC9EA3127DF81511848C43310F540");

    private static final int[] PBOX = {15, 7, 1, 8, 9, 12, 2, 5, 4, 13, 11, 0, 10, 14, 6, 3};
    private static final int[] Y16 = {116, 163, 91, 84, 58, 28, 148, 86, 195, 55, 183, 95, 173, 154, 73, 147};

    private static final int[][] MDS = new int[16][16];
    private static final int[][] MDS_FWD = new int[16][16];
    private static final int[][] MDS_BWD = new int[16][16];
    private static final int[] WEAVE = new int[16];
    private static final int[][][] LATIN4 = latin4Squares();
    private static boolean DEBUG = false;

    static {
        for (int i = 0; i < 16; i++) for (int j = 0; j < 16; j++) MDS[i][j] = gfInv(i ^ Y16[j]);
        for (int i = 0; i < 16; i++) for (int j = 0; j < 16; j++) MDS_FWD[i][j] = MDS[i][PBOX[j]];
        int[][] inv = invertMatrix(MDS);
        for (int i = 0; i < 16; i++) for (int j = 0; j < 16; j++) MDS_BWD[i][j] = inv[PBOX[i]][j];
        for (int i = 0; i < 16; i++) WEAVE[i] = (((i % 4) + (i / 4)) % 4 == 1 || ((i % 4) + (i / 4)) % 4 == 2) ? 1 : 0;
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("dbg")) { dbg(); return; }
        if (args.length > 0 && args[0].equals("kat")) { kat(); return; }
        kat();
    }

    private static void dbg() throws Exception {
        DEBUG = true;
        byte[] k1 = hexBytes("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
        int[][] rk = keySchedule(k1);
        System.out.println("rk0 " + hb(rk[0])); System.out.println("rk1 " + hb(rk[1]));
        Ctx c = dynCtx(rk);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 16; i++) sb.append(String.format("%02X", c.sbox[1][0][i]));
        System.out.println("S10 " + sb);
        for (int ii : new int[]{0,1,2,3,251}) System.out.println("LAT[" + ii + "] " + Arrays.deepToString(LATIN4[ii]));
        System.out.println("L155 " + Arrays.deepToString(LATIN4[155]));
        System.out.println("pb0 " + Arrays.toString(c.pb[0]));
        System.out.println("rp0 " + Arrays.toString(c.rp[0]));
        System.out.println("pb1 " + Arrays.toString(c.pb[1]));
        System.out.println("rp1 " + Arrays.toString(c.rp[1]));
    }
    private static String hb(int[] a) {
        StringBuilder sb = new StringBuilder();
        for (int x : a) sb.append(String.format("%02X", x));
        return sb.toString();
    }

    private static void kat() throws Exception {
        byte[] k0 = hexBytes("0000000000000000000000000000000000000000000000000000000000000000");
        byte[] k1 = hexBytes("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
        byte[] k2 = hexBytes("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
        byte[] k3 = hexBytes("CAFEBABEDEADBEEF0123456789ABCDEFCAFEBABEDEADBEEF0123456789ABCDEF");
        System.out.println("KAT " + h(encryptBlock(hexBytes("00000000000000000000000000000000"), k0)));
        System.out.println("KAT " + h(encryptBlock(hexBytes("00112233445566778899AABBCCDDEEFF"), k1)));
        System.out.println("KAT " + h(encryptBlock(hexBytes("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), k2)));
        System.out.println("KAT " + h(encryptBlock(hexBytes("13579BDF2468ACE013579BDF2468ACE0"), k3)));
        byte[] nonce = hexBytes("00112233445566778899AABB");
        byte[] ks = ctrStream(k1, nonce, 2);
        System.out.println("CTR " + h(ks));
        byte[] pt32 = hexBytes("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        byte[] sealed = seal(k1, nonce, pt32, "TWILL-128-aad".getBytes());
        System.out.println("SEAL " + h(sealed));
        System.out.println("OPEN " + h(open(k1, nonce, sealed, "TWILL-128-aad".getBytes())));
        System.out.println("DEC " + (Arrays.equals(decryptBlock(encryptBlock(hexBytes("00112233445566778899AABBCCDDEEFF"), k1), k1), hexBytes("00112233445566778899AABBCCDDEEFF")) ? "OK" : "FAIL"));
        byte[] mp = hexBytes("00112233445566778899AABBCCDDEEFF");
        byte[] mc = encryptBlock(mp, k1);
        System.out.println("MASKED1 " + (Arrays.equals(encryptBlockMasked(mp, k1, 1, new java.util.Random(1)), mc) ? "OK" : "FAIL"));
        System.out.println("MASKED2 " + (Arrays.equals(encryptBlockMasked(mp, k1, 2, new java.util.Random(2)), mc) ? "OK" : "FAIL"));
        System.out.println("MASKED_CSPRNG " + (Arrays.equals(encryptBlockMasked(mp, k1, 1), mc) ? "OK" : "FAIL"));
    }

    // ------------------------------------------------------------------ GF(2^8)
    public static int gfMul(int a, int b) {
        int r = 0;
        for (int i = 0; i < 8; i++) {
            if ((b & 1) != 0) r ^= a;
            boolean hi = (a & 0x80) != 0;
            a = (a << 1) & 0xFF;
            if (hi) a ^= 0x1D;
            b >>= 1;
        }
        return r;
    }

    public static int gfPow(int x, int e) {
        int r = 1;
        while (e > 0) {
            if ((e & 1) != 0) r = gfMul(r, x);
            x = gfMul(x, x); e >>= 1;
        }
        return r;
    }

    public static int gfInv(int x) { return x == 0 ? 0 : gfPow(x, 254); }

    /** 常数时间 GF(2^8) 乘法（无秘密分支）。 */
    public static int gfMulCt(int a, int b) {
        int r = 0;
        for (int i = 0; i < 8; i++) {
            r ^= (-(b & 1)) & a;
            int hi = -(a >>> 7) & 0x1D;
            a = ((a << 1) & 0xFF) ^ hi;
            b >>>= 1;
        }
        return r;
    }

    /** 常数时间 8-bit 查表：全表扫描 + 掩码选择（无秘密索引）。 */
    public static int ctLookup(int[] tab, int x) {
        int r = 0;
        for (int i = 0; i < 256; i++) {
            int m = ((i ^ x) - 1) >> 31;      // -1 iff i==x
            r ^= m & tab[i];
        }
        return r & 0xFF;
    }

    /** 常数时间相等掩码：a==b 返回 -1，否则 0。 */
    private static int maskEq(int a, int b) { return ((a ^ b) - 1) >> 31; }

    private static int[][] invertMatrix(int[][] m) {
        int n = m.length;
        int[][] a = new int[n][2 * n];
        for (int i = 0; i < n; i++) {
            System.arraycopy(m[i], 0, a[i], 0, n);
            a[i][n + i] = 1;
        }
        for (int col = 0; col < n; col++) {
            int p = -1;
            for (int r = col; r < n; r++) if (a[r][col] != 0) { p = r; break; }
            if (p < 0) throw new IllegalStateException("singular matrix");
            int[] tmp = a[col]; a[col] = a[p]; a[p] = tmp;
            int inv = gfInv(a[col][col]);
            for (int j = 0; j < 2 * n; j++) a[col][j] = gfMul(a[col][j], inv);
            for (int r = 0; r < n; r++) if (r != col && a[r][col] != 0) {
                int f = a[r][col];
                for (int j = 0; j < 2 * n; j++) a[r][j] ^= gfMul(f, a[col][j]);
            }
        }
        int[][] out = new int[n][n];
        for (int i = 0; i < n; i++) System.arraycopy(a[i], n, out[i], 0, n);
        return out;
    }

    // --------------------------------------------------------------- key schedule
    private static int subWord32(int x) {
        int b0 = (x >>> 24) & 255, b1 = (x >>> 16) & 255, b2 = (x >>> 8) & 255, b3 = x & 255;
        return (ctLookup(S0, b0) << 24) | (ctLookup(S1, b1) << 16)
             | (ctLookup(S0, b2) << 8) | ctLookup(S1, b3);
    }

    private static int rotl32(int x, int n) { return Integer.rotateLeft(x, n); }

    private static int rcWord(int r, int i) {
        int c = ((r + 1) * 0x9E3779B9) ^ (i * 0x85EBCA6B) ^ 0x243F6A88;
        c = subWord32(c) ^ rotl32(c, 13);
        return c ^ (((r << 16) | (i << 8)));
    }

    private static int F(int x, int rc) { return rotl32(subWord32(x), 11) ^ rc; }

    /** 256-bit master -> 17 round keys (16 bytes each). */
    public static int[][] keySchedule(byte[] master) {
        int[] w = new int[8];
        for (int i = 0; i < 8; i++)
            w[i] = ((master[4 * i] & 255) << 24) | ((master[4 * i + 1] & 255) << 16)
                 | ((master[4 * i + 2] & 255) << 8) | (master[4 * i + 3] & 255);
        int[][] rk = new int[ROUNDS + 1][16];
        for (int r = 0; r <= ROUNDS; r++) {
            for (int t = 0; t < STIR; t++)
                for (int i = 0; i < 8; i++)
                    w[i] ^= F(w[(i + 1) % 8], rcWord(r, (i + t) % 8));
            for (int k = 0; k < 16; k++) {
                int sh = 24 - 8 * (k % 4);
                rk[r][k] = (((w[k / 4] >> sh) & 255) ^ ((w[4 + k / 4] >> sh) & 255));
            }
        }
        return rk;
    }

    // --------------------------------------------------------------- crypto helpers
    static byte[] sha256(byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (byte[] p : parts) md.update(p);
        return md.digest();
    }

    static byte[] hmac(byte[] key, byte[]... parts) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] p : parts) mac.update(p);
        return mac.doFinal();
    }

    private static final byte[] DYN_KEY = "TWILL-DYN-v1".getBytes();
    private static final byte[] DYN_TAG = "TWILL-DYN".getBytes();
    private static final byte[] P2_TAG = "TWILL-P2".getBytes();
    private static final byte[] P2R_TAG = "TWILL-P2-R".getBytes();

    private static final class Ctx {
        int[][] rk;               // 17 x 16
        int[][][] sbox = new int[ROUNDS + 1][2][256];
        int[][][] sboxInv = new int[ROUNDS + 1][2][256];
        int[][] pb = new int[ROUNDS + 1][16], pbi = new int[ROUNDS + 1][16];
        int[][] rp = new int[ROUNDS + 1][16], rpi = new int[ROUNDS + 1][16];
    }

    private static Ctx dynCtx(int[][] rk) throws Exception {
        Ctx c = new Ctx();
        c.rk = rk;
        Set<String> usedPb = new HashSet<>(), usedRp = new HashSet<>();
        byte[][] prkByRound = new byte[ROUNDS + 1][];
        for (int r = 0; r <= ROUNDS; r++) {
            byte[] head = new byte[32];
            if (r == 0) {
                for (int i = 0; i < 16; i++) { head[i] = (byte) rk[0][i]; head[16 + i] = (byte) rk[0][i]; }
            } else {
                for (int i = 0; i < 16; i++) { head[i] = (byte) rk[r - 1][i]; head[16 + i] = (byte) rk[r][i]; }
            }
            byte[] prk = hmac(DYN_KEY, head);
            prkByRound[r] = prk;
            int[][] pbpi = derivePbox(prk, r, usedPb);
            c.pb[r] = pbpi[0]; c.pbi[r] = pbpi[1];
            int[][] rrp = derivePostperm(prk, r, usedRp);
            c.rp[r] = rrp[0]; c.rpi[r] = rrp[1];
        }
        for (int r = 1; r <= ROUNDS; r++) {
            byte[] prk = prkByRound[r];
            byte[] z = concat(sha256(prk, DYN_TAG, new byte[]{(byte) r}, new byte[]{0}),
                              sha256(prk, DYN_TAG, new byte[]{(byte) r}, new byte[]{1}));
            for (int t = 0; t < 2; t++) {
                int base = 20 * t;
                int k1 = z[base] & 255;
                int beta = z[base + 2] & 255;
                int[] c1 = affFromBits(z, (base + 3) * 8);
                int[] a1 = affineTab(c1);
                int[] tab = new int[256];
                for (int v = 0; v < 256; v++) {
                    int p = gfPow(v ^ k1, 254);
                    tab[v] = a1[p] ^ beta;
                }
                c.sbox[r][t] = tab;
                int[] inv = new int[256];
                for (int i = 0; i < 256; i++) inv[tab[i]] = i;
                c.sboxInv[r][t] = inv;
            }
        }
        return c;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] o = new byte[a.length + b.length];
        System.arraycopy(a, 0, o, 0, a.length);
        System.arraycopy(b, 0, o, a.length, b.length);
        return o;
    }

    private static int gbit(byte[] z, int k) { return (z[k / 8] >> (7 - (k % 8))) & 1; }

    private static int[] affFromBits(byte[] z, int off) {
        int[][] L = new int[8][8], U = new int[8][8];
        for (int i = 0; i < 8; i++) { L[i][i] = 1; U[i][i] = 1; }
        int k = 0;
        for (int i = 0; i < 8; i++) for (int j = 0; j < i; j++) L[i][j] = gbit(z, off + k++);
        for (int i = 0; i < 8; i++) for (int j = i + 1; j < 8; j++) U[i][j] = gbit(z, off + k++);
        int[][] A = new int[8][8];
        for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++) {
            int s = 0;
            for (int t = 0; t < 8; t++) s ^= L[i][t] & U[t][j];
            A[i][j] = s;
        }
        int[] cols = new int[8];
        for (int col = 0; col < 8; col++) {
            int v = 0;
            for (int row = 0; row < 8; row++) v |= A[row][col] << row;
            cols[col] = v;
        }
        return cols;
    }

    private static int[] affineTab(int[] cols) {
        int[] tab = new int[256];
        for (int x = 0; x < 256; x++) {
            int v = 0;
            for (int i = 0; i < 8; i++) if (((x >> i) & 1) != 0) v ^= cols[i];
            tab[x] = v;
        }
        return tab;
    }

    // ---------------------------------------------------------------- P-box layer
    private static final class ByteStream {
        final byte[] prk; final int r; final byte[] tag;
        final ArrayList<Byte> buf = new ArrayList<>();
        ByteStream(byte[] prk, int r, byte[] tag) { this.prk = prk; this.r = r; this.tag = tag; }
        int sb(int i) throws Exception {
            while (buf.size() <= i) {
                int ctr = buf.size() / 32;
                byte[] blk = sha256(prk, tag, new byte[]{(byte) r}, new byte[]{(byte) ctr});
                for (byte b : blk) buf.add(b);
            }
            return buf.get(i) & 255;
        }
    }

    private static boolean cycleOk(int[] pb) {
        boolean[] seen = new boolean[16]; int cur = 0, n = 0;
        while (!seen[cur]) { seen[cur] = true; cur = pb[cur]; n++; }
        if (!(n == 16 && cur == 0)) return false;
        for (boolean b : seen) if (!b) return false;
        return true;
    }

    private static boolean completeOk(int[] pb) {
        for (int c = 0; c < 4; c++) {
            Set<Integer> s = new HashSet<>();
            for (int j = 0; j < 4; j++) s.add(pb[4 * c + j] >> 2);
            if (s.size() != 4) return false;
        }
        return true;
    }

    private static String key(int[] a) { return Arrays.toString(a); }

    private static int[][] derivePbox(byte[] prk, int r, Set<String> used) throws Exception {
        ByteStream bs = new ByteStream(prk, r, P2_TAG);
        int idx = ((bs.sb(0) << 8) | bs.sb(1)) % LATIN4.length;
        if (DEBUG) System.out.println("idx r=" + r + " -> " + idx + " (len " + LATIN4.length + ")");
        int[][] L = LATIN4[idx];
        for (int attempt = 0; attempt < 512; attempt++) {
            int off = 2 + attempt * 12;
            int[] pb = new int[16]; int n = 0;
            for (int c = 0; c < 4; c++) {
                int[] cols = {0, 1, 2, 3};
                for (int i = 3; i > 0; i--) {
                    int j = bs.sb(off++) % (i + 1);
                    int t = cols[i]; cols[i] = cols[j]; cols[j] = t;
                }
                for (int col : cols) pb[n++] = 4 * col + L[c][col];
            }
            if (!cycleOk(pb) || !completeOk(pb)) continue;
            String k = key(pb);
            if (used.contains(k)) continue;
            used.add(k);
            int[] pi = new int[16];
            for (int j = 0; j < 16; j++) pi[pb[j]] = j;
            return new int[][]{pb, pi};
        }
        throw new IllegalStateException("TWILL-P derivation failed");
    }

    private static int[][] derivePostperm(byte[] prk, int r, Set<String> used) throws Exception {
        ByteStream bs = new ByteStream(prk, r, P2R_TAG);
        for (int attempt = 0; attempt < 64; attempt++) {
            int off = attempt * 15;
            int[] rp = new int[16];
            for (int i = 0; i < 16; i++) rp[i] = i;
            for (int i = 15; i > 0; i--) {
                int j = bs.sb(off++) % (i + 1);
                int t = rp[i]; rp[i] = rp[j]; rp[j] = t;
            }
            boolean id = true;
            for (int i = 0; i < 16; i++) if (rp[i] != i) { id = false; break; }
            if (id) continue;
            String k = key(rp);
            if (used.contains(k)) continue;
            used.add(k);
            int[] rpi = new int[16];
            for (int i = 0; i < 16; i++) rpi[rp[i]] = i;
            return new int[][]{rp, rpi};
        }
        throw new IllegalStateException("TWILL-P2-R derivation failed");
    }

    // ------------------------------------------------------------- Latin squares
    private static List<int[]> perms4() {
        List<int[]> out = new ArrayList<>();
        int[] a = {0, 1, 2, 3};
        perm(a, 0, out);
        out.sort(java.util.Arrays::compare);   // itertools.permutations 字典序
        return out;
    }

    private static void perm(int[] a, int k, List<int[]> out) {
        if (k == 4) { out.add(a.clone()); return; }
        for (int i = k; i < 4; i++) {
            int t = a[k]; a[k] = a[i]; a[i] = t;
            perm(a, k + 1, out);
            t = a[k]; a[k] = a[i]; a[i] = t;
        }
    }

    private static int[][][] latin4Squares() {
        List<int[]> perms = perms4();
        List<int[][]> base = new ArrayList<>();
        int[] ident = {0, 1, 2, 3};
        for (int[] r2 : perms) {
            boolean ok = true;
            for (int i = 0; i < 4; i++) if (r2[i] == i) ok = false;
            if (!ok) continue;
            for (int[] r3 : perms) {
                boolean o3 = true;
                for (int i = 0; i < 4; i++) {
                    int a = i, b = r2[i], cc = r3[i];
                    if (a == b || a == cc || b == cc) { o3 = false; break; }
                }
                if (!o3) continue;
                int[] r4 = new int[4];
                for (int i = 0; i < 4; i++) r4[i] = 6 - i - r2[i] - r3[i];
                boolean[] seen = new boolean[4];
                boolean ok4 = true;
                for (int v : r4) { if (v < 0 || v > 3 || seen[v]) ok4 = false; else seen[v] = true; }
                if (!ok4) continue;
                boolean col = true;
                for (int i = 0; i < 4; i++) {
                    Set<Integer> s = new HashSet<>();
                    s.add(i); s.add(r2[i]); s.add(r3[i]); s.add(r4[i]);
                    if (s.size() != 4) { col = false; break; }
                }
                if (!col) continue;
                base.add(new int[][]{ident, r2, r3, r4});
            }
        }
        LinkedHashMap<String, int[][]> out = new LinkedHashMap<>();
        for (int[] sig : perms)
            for (int[][] L : base) {
                int[][] ls = new int[4][4];
                for (int c = 0; c < 4; c++) for (int j = 0; j < 4; j++) ls[c][j] = sig[L[c][j]];
                StringBuilder sb = new StringBuilder();
                for (int[] row : ls) for (int v : row) sb.append((char) ('0' + v));
                if (!out.containsKey(sb.toString())) out.put(sb.toString(), ls);
            }
        return out.values().toArray(new int[0][0][0]);
    }

    // --------------------------------------------------------------- round layer
    /** 恒时 S 层：全表扫描 + 掩码选择（v0.11.7 口径的 Java 版）。 */
    private static void subBytes(int[] st, int r, Ctx c, boolean inv) {
        for (int i = 0; i < 16; i++) {
            int t = WEAVE[(i + 4 * (r % 4)) % 16];
            int[] tab = inv ? c.sboxInv[r][t] : c.sbox[r][t];
            st[i] = ctLookup(tab, st[i]);
        }
    }

    private static final Map<String, int[]> INV_CACHE = new HashMap<>();
    private static int[] invSbox(int[] s) {
        int[] inv = new int[256];
        for (int i = 0; i < 256; i++) inv[s[i]] = i;
        return inv;
    }

    private static int[] permuteFwd(int[] x, int r, Ctx c) {
        int[] y = new int[16];
        int[] pb = c.pb[r], pbi = c.pbi[r], rp = c.rp[r];
        for (int i = 0; i < 16; i++) {
            int acc = 0;
            for (int p = 0; p < 16; p++) acc ^= gfMulCt(MDS_FWD[rp[i]][pbi[p]], x[p]);
            y[i] = acc;
        }
        return y;
    }

    private static int[] permuteInv(int[] y, int r, Ctx c) {
        int[] x = new int[16];
        int[] pbi = c.pbi[r], rp = c.rp[r];
        for (int i = 0; i < 16; i++) {
            int acc = 0;
            for (int q = 0; q < 16; q++) acc ^= gfMulCt(MDS_BWD[pbi[i]][rp[q]], y[q]);
            x[i] = acc;
        }
        return x;
    }

    private static int[] xor(int[] a, int[] b) {
        int[] o = new int[16];
        for (int i = 0; i < 16; i++) o[i] = a[i] ^ b[i];
        return o;
    }

    private static int[] toState(byte[] b) {
        int[] s = new int[16];
        for (int i = 0; i < 16; i++) s[i] = b[i] & 255;
        return s;
    }

    private static byte[] fromState(int[] s) {
        byte[] b = new byte[16];
        for (int i = 0; i < 16; i++) b[i] = (byte) s[i];
        return b;
    }

    public static byte[] encryptBlock(byte[] pt, byte[] key) throws Exception {
        int[][] rk = keySchedule(key);
        Ctx c = dynCtx(rk);
        int[] st = xor(toState(pt), rk[0]);
        st = permuteFwd(st, 0, c);
        for (int r = 1; r <= ROUNDS; r++) {
            subBytes(st, r, c, false);
            if (r < ROUNDS) st = permuteFwd(st, r, c);
            st = xor(st, rk[r]);
        }
        return fromState(st);
    }

    public static byte[] decryptBlock(byte[] ct, byte[] key) throws Exception {
        int[][] rk = keySchedule(key);
        Ctx c = dynCtx(rk);
        int[] st = xor(toState(ct), rk[ROUNDS]);
        subBytes(st, ROUNDS, c, true);
        for (int r = ROUNDS - 1; r >= 1; r--) {
            st = xor(st, rk[r]);
            st = permuteInv(st, r, c);
            subBytes(st, r, c, true);
        }
        st = permuteInv(st, 0, c);
        st = xor(st, rk[0]);
        return fromState(st);
    }

    // ---------------------------------------------------------- masked (ISW)
    static final class ISW {
        final int d, n; final java.util.Random rng;
        long nAnd = 0, nXor = 0, nRand = 0;
        ISW(int d, java.util.Random rng) { this.d = d; this.n = d + 1; this.rng = rng; }
        int[] share(int v) {
            int[] s = new int[n]; int x = 0;
            for (int i = 0; i < d; i++) { s[i] = rng.nextInt(256); x ^= s[i]; }
            s[d] = (v ^ x) & 255;
            return s;
        }
        static int unshare(int[] s) { int x = 0; for (int v : s) x ^= v; return x; }
        int[] and(int[] a, int[] b) {
            int[] c = new int[n];
            for (int i = 0; i < n; i++) c[i] = a[i] & b[i];
            nAnd += n;
            for (int i = 0; i < n; i++)
                for (int j = i + 1; j < n; j++) {
                    int r = rng.nextInt(2);
                    nRand++;
                    c[i] ^= r ^ (a[i] & b[j]);
                    c[j] ^= r ^ (a[j] & b[i]);
                    nAnd += 2; nXor += 4;
                }
            return c;
        }
        int[][] evalAnf(int[][][] anf, int[][] X) {
            int[][] Y = new int[8][n];
            for (int k = 0; k < 8; k++)
                for (int[] mono : anf[k]) {
                    if (mono.length == 0) { Y[k][0] ^= 1; nXor++; continue; }
                    int[] v = X[mono[0]].clone();
                    for (int t = 1; t < mono.length; t++) v = and(v, X[mono[t]]);
                    for (int q = 0; q < n; q++) Y[k][q] ^= v[q];
                    nXor += n;
                }
            return Y;
        }
    }

    /** ANF of an S-box (Möbius). Returns per output bit a list of monomials (arrays of bit indices). */
    static int[][][] anfCircuit(int[] sbox) {
        int[][][] out = new int[8][][];
        for (int k = 0; k < 8; k++) {
            int[] c = new int[256];
            for (int x = 0; x < 256; x++) c[x] = (sbox[x] >> k) & 1;
            for (int i = 0; i < 8; i++)
                for (int m = 0; m < 256; m++)
                    if ((m & (1 << i)) != 0) c[m] ^= c[m ^ (1 << i)];
            int cnt = 0;
            for (int m = 0; m < 256; m++) if (c[m] != 0) cnt++;
            int[][] mono = new int[cnt][];
            int p = 0;
            for (int m = 0; m < 256; m++) if (c[m] != 0) {
                int[] mm = new int[Integer.bitCount(m)];
                int b = 0;
                for (int j = 0; j < 8; j++) if ((m >> j & 1) != 0) mm[b++] = j;
                mono[p++] = mm;
            }
            out[k] = mono;
        }
        return out;
    }

    private static int[][] permuteMasked(int[][] st, int r, Ctx c, ISW isw) {
        int n = isw.n;
        int[] pb = c.pb[r], rp = c.rp[r];
        int[][] src = new int[16][n];
        for (int j = 0; j < 16; j++)
            for (int p = 0; p < 16; p++) {
                int m = maskEq(pb[j], p);
                for (int q = 0; q < n; q++) src[j][q] ^= m & st[p][q];
            }
        int[][] o = new int[16][n];
        for (int i = 0; i < 16; i++)
            for (int j = 0; j < 16; j++) {
                int coef = MDS_FWD[i][j];
                for (int q = 0; q < n; q++) o[i][q] ^= gfMulCt(coef, src[j][q]);
            }
        int[][] out = new int[16][n];
        for (int i = 0; i < 16; i++)
            for (int p = 0; p < 16; p++) {
                int m = maskEq(rp[i], p);
                for (int q = 0; q < n; q++) out[i][q] ^= m & o[p][q];
            }
        return out;
    }

    /** d 阶 ISW 掩码加密（默认 RNG = java.security.SecureRandom，同 Python secrets.SystemRandom 口径）。 */
    public static byte[] encryptBlockMasked(byte[] pt, byte[] key, int d) throws Exception {
        return encryptBlockMasked(pt, key, d, new java.security.SecureRandom());
    }

    /** d 阶 ISW 掩码加密（与 encryptBlock 输出逐字节等价）。 */
    public static byte[] encryptBlockMasked(byte[] pt, byte[] key, int d, java.util.Random rng) throws Exception {
        int[][] rk = keySchedule(key);
        Ctx c = dynCtx(rk);
        ISW isw = new ISW(d, rng);
        int[][] st = new int[16][];
        for (int i = 0; i < 16; i++) st[i] = isw.share(pt[i] & 255);
        for (int i = 0; i < 16; i++) st[i][0] ^= rk[0][i];
        if (true) st = permuteMasked(st, 0, c, isw);       // INITIAL_P
        int[][][][][] anfs = new int[ROUNDS + 1][2][][][];
        for (int r = 1; r <= ROUNDS; r++)
            for (int t = 0; t < 2; t++) anfs[r][t] = anfCircuit(c.sbox[r][t]);
        for (int r = 1; r <= ROUNDS; r++) {
            int[][] o = new int[16][];
            for (int i = 0; i < 16; i++) {
                int t = WEAVE[(i + 4 * (r % 4)) % 16];
                int[][] X = new int[8][d + 1];
                for (int k = 0; k < 8; k++)
                    for (int q = 0; q <= d; q++) X[k][q] = (st[i][q] >> k) & 1;
                int[][] Y = isw.evalAnf(anfs[r][t], X);
                int[] sh = new int[d + 1];
                for (int q = 0; q <= d; q++) {
                    int v = 0;
                    for (int k = 0; k < 8; k++) v |= Y[k][q] << k;
                    sh[q] = v;
                }
                o[i] = sh;
            }
            st = o;
            if (r < ROUNDS) st = permuteMasked(st, r, c, isw);
            for (int i = 0; i < 16; i++) st[i][0] ^= rk[r][i];
        }
        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) out[i] = (byte) ISW.unshare(st[i]);
        return out;
    }

    // ------------------------------------------------------------------ CTR/AEAD
    public static byte[] ctrStream(byte[] key, byte[] nonce, int nblocks) throws Exception {
        int[][] rk = keySchedule(key);
        Ctx c = dynCtx(rk);
        byte[] out = new byte[nblocks * 16];
        for (int i = 0; i < nblocks; i++) {
            byte[] blk = new byte[16];
            System.arraycopy(nonce, 0, blk, 0, 12);
            blk[12] = (byte) (i >>> 24); blk[13] = (byte) (i >>> 16);
            blk[14] = (byte) (i >>> 8); blk[15] = (byte) i;
            // encryptBlock uses keySchedule+dynCtx each call: fine for KAT, slow for bulk.
            byte[] ks = encryptBlock(blk, key);
            System.arraycopy(ks, 0, out, i * 16, 16);
        }
        return out;
    }

    private static byte[] sivMsg(byte[] nonce, byte[] aad, byte[] pt) {
        byte[] out = new byte[8 + nonce.length + 8 + aad.length + 8 + pt.length];
        int o = 0;
        putLen(out, o, nonce.length); o += 8;
        System.arraycopy(nonce, 0, out, o, nonce.length); o += nonce.length;
        putLen(out, o, aad.length); o += 8;
        System.arraycopy(aad, 0, out, o, aad.length); o += aad.length;
        putLen(out, o, pt.length); o += 8;
        System.arraycopy(pt, 0, out, o, pt.length);
        return out;
    }

    private static void putLen(byte[] b, int o, long v) {
        for (int i = 0; i < 8; i++) b[o + i] = (byte) (v >>> (56 - 8 * i));
    }

    public static byte[] seal(byte[] key, byte[] nonce, byte[] pt, byte[] aad) throws Exception {
        byte[] prk = hmac("TWILL-SIV-DOMAIN".getBytes(), key);
        byte[] mk = sha256(prk, "mac".getBytes());
        byte[] ek = sha256(prk, "enc".getBytes());
        byte[] tag = Arrays.copyOf(hmac(mk, sivMsg(nonce, aad, pt)), 16);
        int nb = (pt.length + 15) / 16;
        byte[] ks = new byte[nb * 16];
        int[][] rk = keySchedule(ek);
        Ctx c = dynCtx(rk);
        int[] c0 = toState(tag);
        BigInteger128 cur = new BigInteger128(c0);
        for (int i = 0; i < nb; i++) {
            byte[] blk = cur.addSmall(i).toBytes();
            byte[] ksb = encryptCtx(blk, rk, c);
            System.arraycopy(ksb, 0, ks, 16 * i, 16);
        }
        byte[] out = new byte[pt.length + 16];
        for (int i = 0; i < pt.length; i++) out[i] = (byte) (pt[i] ^ ks[i]);
        System.arraycopy(tag, 0, out, pt.length, 16);
        return out;
    }

    public static byte[] open(byte[] key, byte[] nonce, byte[] sealed, byte[] aad) throws Exception {
        byte[] ct = Arrays.copyOf(sealed, sealed.length - 16);
        byte[] tag = Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length);
        byte[] prk = hmac("TWILL-SIV-DOMAIN".getBytes(), key);
        byte[] mk = sha256(prk, "mac".getBytes());
        byte[] ek = sha256(prk, "enc".getBytes());
        int nb = (ct.length + 15) / 16;
        int[][] rk = keySchedule(ek);
        Ctx c = dynCtx(rk);
        BigInteger128 cur = new BigInteger128(toState(tag));
        byte[] pt = new byte[ct.length];
        for (int i = 0; i < nb; i++) {
            byte[] ks = encryptCtx(cur.addSmall(i).toBytes(), rk, c);
            for (int j = 0; j < 16 && 16 * i + j < ct.length; j++) pt[16 * i + j] = (byte) (ct[16 * i + j] ^ ks[j]);
        }
        byte[] exp = Arrays.copyOf(hmac(mk, sivMsg(nonce, aad, pt)), 16);
        if (!MessageDigest.isEqual(tag, exp)) throw new IllegalArgumentException("auth failed");
        return pt;
    }

    private static byte[] encryptCtx(byte[] pt, int[][] rk, Ctx c) {
        int[] st = xor(toState(pt), rk[0]);
        st = permuteFwd(st, 0, c);
        for (int r = 1; r <= ROUNDS; r++) {
            subBytes(st, r, c, false);
            if (r < ROUNDS) st = permuteFwd(st, r, c);
            st = xor(st, rk[r]);
        }
        return fromState(st);
    }

    /** 128-bit unsigned counter as 16 bytes big-endian. */
    private static final class BigInteger128 {
        final byte[] b = new byte[16];
        BigInteger128(int[] s) { for (int i = 0; i < 16; i++) b[i] = (byte) s[i]; }
        BigInteger128 addSmall(int k) {
            BigInteger128 o = new BigInteger128(toState(b));
            int carry = k;
            for (int i = 15; i >= 0 && carry != 0; i--) {
                int v = (o.b[i] & 255) + (carry & 0xFF);
                o.b[i] = (byte) v;
                carry = (carry >>> 8) + (v >>> 8);
            }
            return o;
        }
        byte[] toBytes() { return b.clone(); }
    }

    // ------------------------------------------------------------------ util
    private static int[] hex(String s) {
        int n = s.length() / 2;
        int[] o = new int[n];
        for (int i = 0; i < n; i++) o[i] = Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return o;
    }

    private static String h(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02X", x));
        return sb.toString();
    }

    private static byte[] hexBytes(String s) {
        int[] v = hex(s);
        byte[] b = new byte[v.length];
        for (int i = 0; i < v.length; i++) b[i] = (byte) v[i];
        return b;
    }
}
