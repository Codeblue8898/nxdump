package com.nxdump.core;

import java.util.Arrays;

/**
 * Atmosphere "bucket tree" table: 0x4000-byte nodes; node 0 (plus the L2 offset nodes) index the entry sets,
 * each entry set is {index, count, end offset} followed by its entries. Every entry set is read in order.
 */
final class BucketTree {
    final byte[] entries;       // count * entrySize
    final int entrySize, count;
    final long end;             // end offset from the node 0 header (size of the storage the tree describes)

    private BucketTree(byte[] entries, int entrySize, int count, long end) {
        this.entries = entries; this.entrySize = entrySize; this.count = count; this.end = end;
    }

    long le64(int entry, int off) { return Bin.le64(entries, entry * entrySize + off); }
    int le32(int entry, int off) { return Bin.le32(entries, entry * entrySize + off); }
    int u8(int entry, int off) { return entries[entry * entrySize + off] & 0xFF; }

    static BucketTree parse(byte[] table, int entrySize, int count, String what) throws NxException {
        final int node = 0x4000;
        if (count <= 0) throw new NxException(what + ": empty table");
        int perSet = (node - 0x10) / entrySize;
        int sets = (count + perSet - 1) / perSet;
        int perNode = (node - 0x10) / 8;
        int l2 = 0;
        if (sets > perNode) {
            int l2Count = (sets + perNode - 1) / perNode;
            l2 = (sets - (perNode - (l2Count - 1)) + perNode - 1) / perNode;
        }
        long setBase = (long) node * (1 + l2);
        if (table.length < 0x10) throw new NxException(what + ": table too small");
        long end = Bin.le64(table, 8);
        byte[] out = new byte[count * entrySize];
        int filled = 0;
        for (int s = 0; s < sets; s++) {
            long b = setBase + (long) s * node;
            if (b + node > table.length) throw new NxException(what + ": table truncated");
            int bi = (int) b;
            int idx = Bin.le32(table, bi), n = Bin.le32(table, bi + 4);
            if (idx != s || n <= 0 || n > perSet)
                throw new NxException(what + ": bad entry set " + s + " (wrong key or damaged file)");
            if (filled + n > count) throw new NxException(what + ": more entries than the header says");
            System.arraycopy(table, bi + 0x10, out, filled * entrySize, n * entrySize);
            filled += n;
        }
        if (filled != count) throw new NxException(what + ": " + filled + " entries, header says " + count);
        return new BucketTree(out, entrySize, count, end);
    }

    /** Index of the last value in a that is &lt;= v (a is ascending, a[0] &lt;= v). */
    static int floor(long[] a, long v) {
        int i = Arrays.binarySearch(a, v);
        if (i >= 0) {
            while (i + 1 < a.length && a[i + 1] == v) i++;
            return i;
        }
        return Math.max(0, -i - 2);
    }
}
