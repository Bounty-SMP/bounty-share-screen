using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace BountyLens
{
    // Reads zip and jar files. A mod folder holds hundreds of thousands of small files, and the reader of Windows makes
    // several objects for each of them. This one keeps using the same memory, so the other checks do not have to wait.
    sealed class ZipItem
    {
        public string FullName; string name;
        public string Name { get { return name ?? (name = FullName.Substring(FullName.LastIndexOfAny(new char[] { '/', '\\' }) + 1)); } }
        public long Length, Packed, Offset; public int Method; public uint Stamp;
        public DateTime Time
        {
            get
            {
                try { return new DateTime(1980 + (int)(Stamp >> 25), (int)(Stamp >> 21 & 15), (int)(Stamp >> 16 & 31), (int)(Stamp >> 11 & 31), (int)(Stamp >> 5 & 63), (int)(Stamp & 31) * 2, DateTimeKind.Local); }
                catch (ArgumentOutOfRangeException) { return new DateTime(1980, 1, 1); }
            }
        }
    }

    sealed class Zip : IDisposable
    {
        // Memory that is handed out and taken back, by size.
        static readonly ConcurrentBag<byte[]>[] spare = new ConcurrentBag<byte[]>[32];
        static Zip() { for (int i = 0; i < spare.Length; i++) spare[i] = new ConcurrentBag<byte[]>(); }
        static int Class(int size) { int c = 16; while (c < 30 && 1 << c < size) c++; return c; }
        public static byte[] Borrow(int size) { byte[] b; int c = Class(size); return spare[c].TryTake(out b) ? b : new byte[Math.Max(size, 1 << c)]; }
        public static void Return(byte[] b) { if (b == null || b.Length != 1 << Class(b.Length)) return; int c = Class(b.Length); if (c < 22 || spare[c].Count < 2) spare[c].Add(b); } // two large ones of a size are enough
        public static void Forget() { foreach (ConcurrentBag<byte[]> bag in spare) { byte[] b; while (bag.TryTake(out b)) { } } }

        public readonly List<ZipItem> Entries = new List<ZipItem>();
        byte[] data, packed; readonly long size; readonly Stream file; readonly bool own;

        public Zip(byte[] bytes, int length) { data = bytes; size = length; Directory(); }
        public Zip(Stream s, bool close) { file = s; size = s.Length; own = close; try { Directory(); } catch (Exception) { Dispose(); throw; } }

        // Small files are read whole, large ones piece by piece.
        public static Zip Open(string path)
        {
            FileStream s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
            return new Zip(s, true);
        }

        public void Dispose() { Return(packed); packed = null; if (own) file.Dispose(); }

        void At(long at, byte[] to, int count)
        {
            if (at < 0 || count < 0 || at + count > size) throw new InvalidDataException();
            if (data != null) { Buffer.BlockCopy(data, (int)at, to, 0, count); return; }
            file.Position = at;
            for (int n, got = 0; got < count; got += n) if ((n = file.Read(to, got, count - got)) <= 0) throw new InvalidDataException();
        }

        static uint U4(byte[] b, int at) { return BitConverter.ToUInt32(b, at); }
        static int U2(byte[] b, int at) { return BitConverter.ToUInt16(b, at); }

        void Directory()
        {
            int tail = (int)Math.Min(size, 65557);
            byte[] end = Borrow(tail), all = null;
            try
            {
                At(size - tail, end, tail);
                int e = tail - 22;
                while (e >= 0 && U4(end, e) != 0x06054B50) e--;
                if (e < 0) throw new InvalidDataException();
                long at = size - tail + e, length = U4(end, e + 12), start = U4(end, e + 16), stop = at;
                if ((start == 0xFFFFFFFF || length == 0xFFFFFFFF || U2(end, e + 10) == 0xFFFF) && e >= 20 && U4(end, e - 20) == 0x07064B50)
                {
                    byte[] big = new byte[56];
                    stop = BitConverter.ToInt64(end, e - 12);
                    At(stop, big, 56);
                    if (U4(big, 0) != 0x06064B50) throw new InvalidDataException();
                    length = BitConverter.ToInt64(big, 40); start = BitConverter.ToInt64(big, 48);
                }
                // Something can be put in front of a jar. Java then counts from the end, and so does this.
                long shift = stop - length - start;
                if (length < 0 || length > 256 << 20 || shift < 0) throw new InvalidDataException();
                all = Borrow((int)length + 4);
                At(start + shift, all, (int)length);
                for (int i = 0; i + 46 <= length && U4(all, i) == 0x02014B50; )
                {
                    int name = U2(all, i + 28), extra = U2(all, i + 30), note = U2(all, i + 32);
                    if (i + 46 + name + extra > length) throw new InvalidDataException();
                    ZipItem z = new ZipItem();
                    z.FullName = Encoding.UTF8.GetString(all, i + 46, name);
                    z.Method = U2(all, i + 10); z.Stamp = U4(all, i + 12);
                    z.Packed = U4(all, i + 20); z.Length = U4(all, i + 24); z.Offset = U4(all, i + 42);
                    if (z.Packed == 0xFFFFFFFF || z.Length == 0xFFFFFFFF || z.Offset == 0xFFFFFFFF)
                        for (int x = i + 46 + name, last = x + extra; x + 4 <= last; x += 4 + U2(all, x + 2))
                        {
                            if (U2(all, x) != 1) continue;
                            int p = x + 4;
                            if (z.Length == 0xFFFFFFFF && p + 8 <= last) { z.Length = BitConverter.ToInt64(all, p); p += 8; }
                            if (z.Packed == 0xFFFFFFFF && p + 8 <= last) { z.Packed = BitConverter.ToInt64(all, p); p += 8; }
                            if (z.Offset == 0xFFFFFFFF && p + 8 <= last) z.Offset = BitConverter.ToInt64(all, p);
                            break;
                        }
                    z.Offset += shift;
                    Entries.Add(z);
                    i += 46 + name + extra + note;
                }
            }
            finally { Return(end); Return(all); }
        }

        readonly byte[] head = new byte[30];

        // Unpacks one file. Returns how many bytes there are.
        public int Read(ZipItem z, ref byte[] to)
        {
            if (z.Length > 1 << 29 || z.Packed > 1 << 29) throw new InvalidDataException();
            At(z.Offset, head, 30);
            if (U4(head, 0) != 0x04034B50) throw new InvalidDataException();
            long from = z.Offset + 30 + U2(head, 26) + U2(head, 28);
            int want = (int)z.Length, have = (int)z.Packed;
            if (to == null || to.Length < want) to = new byte[Math.Max(want, 1 << Class(want))];
            if (from + have > size) throw new InvalidDataException();
            if (z.Method == 0) { want = Math.Min(want, have); At(from, to, want); return want; }
            if (z.Method != 8) throw new InvalidDataException();
            byte[] source = data; int at = (int)from;
            if (source == null)
            {
                if (packed == null || packed.Length < have) { Return(packed); packed = Borrow(have); }
                At(from, packed, have);
                source = packed; at = 0;
            }
            return (inflate ?? (inflate = new Inflate())).Run(source, at, have, to, want);
        }

        public string Text(ZipItem z)
        {
            byte[] b = null;
            int n = Read(z, ref b);
            using (StreamReader r = new StreamReader(new MemoryStream(b, 0, n))) return r.ReadToEnd();
        }

        [ThreadStatic] static Inflate inflate;
    }

    // Unpacks "deflate", the way zip files are packed (RFC 1951).
    sealed class Inflate
    {
        const int Fast = 10;
        // For every start of a code: the symbol and how many bits it took. Longer codes are looked up bit by bit.
        sealed class Tree
        {
            public readonly short[] Quick = new short[1 << Fast]; readonly int[] count = new int[16], next = new int[16]; readonly short[] symbol = new short[320];
            public void Build(byte[] lengths, int at, int n)
            {
                Array.Clear(Quick, 0, Quick.Length); Array.Clear(count, 0, 16);
                for (int i = 0; i < n; i++) count[lengths[at + i]]++;
                count[0] = 0;
                int left = 1;
                for (int i = 1; i < 16; i++) { left = (left << 1) - count[i]; if (left < 0) throw new InvalidDataException(); }
                next[1] = 0;
                for (int i = 1; i < 15; i++) next[i + 1] = next[i] + count[i];
                for (int i = 0; i < n; i++) if (lengths[at + i] != 0) symbol[next[lengths[at + i]]++] = (short)i;
                for (int length = 1, code = 0, index = 0; length <= Fast; length++, code <<= 1)
                    for (int i = 0; i < count[length]; i++, code++, index++)
                    {
                        int back = 0;
                        for (int b = 0; b < length; b++) if ((code >> b & 1) != 0) back |= 1 << length - 1 - b;
                        for (short value = (short)(symbol[index] << 4 | length); back < 1 << Fast; back += 1 << length) Quick[back] = value;
                    }
            }
            public int Slow(ulong bits, out int used)
            {
                int code = 0, first = 0, index = 0;
                for (used = 1; used < 16; used++)
                {
                    code |= (int)(bits & 1); bits >>= 1;
                    int n = count[used];
                    if (code - n < first) return symbol[index + code - first];
                    index += n; first = first + n << 1; code <<= 1;
                }
                throw new InvalidDataException();
            }
        }

        static readonly int[] LengthBase = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
        static readonly int[] LengthMore = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
        static readonly int[] BackBase = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
        static readonly int[] BackMore = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
        static readonly byte[] Order = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
        readonly Tree letters = new Tree(), backs = new Tree(), fixedLetters = new Tree(), fixedBacks = new Tree();
        readonly byte[] lengths = new byte[340];

        public Inflate()
        {
            for (int i = 0; i < 288; i++) lengths[i] = (byte)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
            fixedLetters.Build(lengths, 0, 288);
            for (int i = 0; i < 30; i++) lengths[i] = 5;
            fixedBacks.Build(lengths, 0, 30);
        }

        byte[] s; int at, end, count; ulong bits;

        void Fill()
        {
            // Eight bytes at once. Those that do not fit are read again next time, with the same outcome.
            if (at + 8 <= end)
            {
                if (count > 48) return;
                bits |= BitConverter.ToUInt64(s, at) << count;
                int more = 63 - count >> 3;
                at += more; count += more * 8;
                return;
            }
            while (count <= 48)
            {
                if (at < end) bits |= (ulong)s[at] << count;
                else if (at > end + 16) throw new InvalidDataException(); // the file stops too early
                at++; count += 8;
            }
        }
        int Take(int n) { Fill(); int v = (int)(bits & (1UL << n) - 1); bits >>= n; count -= n; return v; }
        int Next(Tree t)
        {
            Fill();
            int q = t.Quick[bits & (1 << Fast) - 1], used;
            if (q != 0) { used = q & 15; q >>= 4; }
            else q = t.Slow(bits, out used);
            bits >>= used; count -= used;
            return q;
        }

        // Unpacks up to "want" bytes and returns how many there were.
        public int Run(byte[] source, int from, int length, byte[] to, int want)
        {
            s = source; at = from; end = from + length; bits = 0; count = 0;
            int o = 0;
            for (bool last = false; !last && o < want; )
            {
                last = Take(1) == 1;
                int kind = Take(2);
                if (kind == 0)
                {
                    int skip = count & 7; bits >>= skip; count -= skip;
                    int n = Take(16); Take(16);
                    at -= count / 8; bits = 0; count = 0;
                    if (at + n > end) throw new InvalidDataException();
                    int copy = Math.Min(n, want - o);
                    Buffer.BlockCopy(s, at, to, o, copy);
                    o += copy; at += n;
                    continue;
                }
                if (kind == 3) throw new InvalidDataException();
                Tree a = fixedLetters, b = fixedBacks;
                if (kind == 2)
                {
                    int nl = Take(5) + 257, nb = Take(5) + 1, nc = Take(4) + 4;
                    Array.Clear(lengths, 0, 19);
                    for (int i = 0; i < nc; i++) lengths[Order[i]] = (byte)Take(3);
                    letters.Build(lengths, 0, 19);
                    for (int i = 0; i < nl + nb; )
                    {
                        int v = Next(letters);
                        if (v < 16) { lengths[i++] = (byte)v; continue; }
                        byte again = 0;
                        if (v == 16) { if (i == 0) throw new InvalidDataException(); again = lengths[i - 1]; }
                        int times = v == 16 ? 3 + Take(2) : v == 17 ? 3 + Take(3) : 11 + Take(7);
                        if (i + times > nl + nb) throw new InvalidDataException();
                        while (times-- > 0) lengths[i++] = again;
                    }
                    letters.Build(lengths, 0, nl); backs.Build(lengths, nl, nb);
                    a = letters; b = backs;
                }
                while (o < want)
                {
                    // One fill holds a letter code, its extra bits, a distance code and its extra bits (48 at most).
                    Fill();
                    int q = a.Quick[bits & (1 << Fast) - 1], used;
                    if (q != 0) { used = q & 15; q >>= 4; } else q = a.Slow(bits, out used);
                    bits >>= used; count -= used;
                    if (q < 256) { to[o++] = (byte)q; continue; }
                    if (q == 256) break;
                    q -= 257;
                    if (q > 28) throw new InvalidDataException();
                    int run = LengthBase[q] + (int)(bits & (1UL << LengthMore[q]) - 1);
                    bits >>= LengthMore[q]; count -= LengthMore[q];
                    int d = b.Quick[bits & (1 << Fast) - 1];
                    if (d != 0) { used = d & 15; d >>= 4; } else d = b.Slow(bits, out used);
                    bits >>= used; count -= used;
                    if (d > 29) throw new InvalidDataException();
                    int back = BackBase[d] + (int)(bits & (1UL << BackMore[d]) - 1);
                    bits >>= BackMore[d]; count -= BackMore[d];
                    if (back > o) throw new InvalidDataException();
                    if (run > want - o) run = want - o;
                    if (back >= run && run > 8) { Buffer.BlockCopy(to, o - back, to, o, run); o += run; }
                    else while (run-- > 0) { to[o] = to[o - back]; o++; }
                }
            }
            s = null;
            return o;
        }
    }
}
