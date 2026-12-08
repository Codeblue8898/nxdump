package com.nxdump.core;

/** LZ4 block decompressor (no frame header), as used by the NCA compression layer. */
final class Lz4 {
    private Lz4() {}

    /** Decompresses src[0..n) into dst, which must be filled exactly. Returns false if the data is invalid. */
    static boolean decompress(byte[] src, int n, byte[] dst) {
        int ip = 0, op = 0, oend = dst.length;
        while (ip < n) {
            int token = src[ip++] & 0xFF;
            int lit = token >>> 4;
            if (lit == 15) {
                int b;
                do {
                    if (ip >= n) return false;
                    b = src[ip++] & 0xFF;
                    lit += b;
                } while (b == 255);
            }
            if (n - ip < lit || oend - op < lit) return false;
            System.arraycopy(src, ip, dst, op, lit);
            op += lit; ip += lit;
            if (ip >= n) break;                       // the last sequence has only literals
            if (n - ip < 2) return false;
            int offset = (src[ip] & 0xFF) | (src[ip + 1] & 0xFF) << 8;
            ip += 2;
            if (offset == 0 || offset > op) return false;
            int ml = token & 15;
            if (ml == 15) {
                int b;
                do {
                    if (ip >= n) return false;
                    b = src[ip++] & 0xFF;
                    ml += b;
                } while (b == 255);
            }
            ml += 4;
            if (oend - op < ml) return false;
            int m = op - offset;
            for (int k = 0; k < ml; k++) dst[op + k] = dst[m + k];
            op += ml;
        }
        return op == oend;
    }
}
