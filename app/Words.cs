using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace BountyLens
{
    // Looks for all words of a list of rules in one pass over the bytes (Aho-Corasick), however many words there are.
    // A rule is a name and some groups, one per line. Every group needs one of its words (split by |), written with one or two bytes a letter.
    sealed class RuleSearch
    {
        readonly string[] names; readonly int[][][] groups; // rule, group, word numbers; -1: always there
        readonly int[] table; readonly int[][] ends; readonly int words;

        public RuleSearch(string[] rules)
        {
            Dictionary<string, int> known = new Dictionary<string, int>(StringComparer.Ordinal);
            List<int[]> next = new List<int[]> { new int[256] };
            List<List<int>> done = new List<List<int>> { new List<int>() };
            names = new string[rules.Length]; groups = new int[rules.Length][][];
            for (int r = 0; r < rules.Length; r++)
            {
                string[] lines = rules[r].Split('\n');
                names[r] = lines[0]; groups[r] = new int[lines.Length - 1][];
                for (int g = 1; g < lines.Length; g++)
                {
                    string[] all = lines[g].Split('|');
                    groups[r][g - 1] = new int[all.Length];
                    for (int w = 0; w < all.Length; w++)
                    {
                        int id;
                        if (all[w].Length == 0) id = -1;
                        else if (!known.TryGetValue(all[w], out id))
                        {
                            known[all[w]] = id = known.Count;
                            byte[] wide = new byte[all[w].Length * 2 - 1], plain = new byte[all[w].Length];
                            bool fits = true;
                            for (int i = 0; i < plain.Length; i++) { char c = all[w][i]; if (c > 255) fits = false; plain[i] = (byte)c; wide[i * 2] = (byte)c; }
                            if (fits) { Add(plain, id, next, done); Add(wide, id, next, done); }
                        }
                        groups[r][g - 1][w] = id;
                    }
                }
            }
            words = known.Count;
            table = new int[next.Count * 256];
            int[] fail = new int[next.Count];
            Queue<int> queue = new Queue<int>();
            for (int c = 0; c < 256; c++) { table[c] = next[0][c]; if (next[0][c] != 0) queue.Enqueue(next[0][c]); }
            while (queue.Count > 0)
            {
                int state = queue.Dequeue();
                done[state].AddRange(done[fail[state]]);
                for (int c = 0; c < 256; c++)
                {
                    int child = next[state][c];
                    if (child == 0) { table[state * 256 + c] = table[fail[state] * 256 + c]; continue; }
                    table[state * 256 + c] = child;
                    fail[child] = table[fail[state] * 256 + c];
                    queue.Enqueue(child);
                }
            }
            ends = new int[next.Count][];
            for (int i = 0; i < next.Count; i++) ends[i] = done[i].Count == 0 ? null : done[i].ToArray();
        }

        // For texts: capital letters count as small ones. The words themselves are written small.
        public RuleSearch AnyCase()
        {
            for (int state = 0; state < table.Length; state += 256) for (int c = 'A'; c <= 'Z'; c++) table[state + c] = table[state + c + 32];
            return this;
        }

        // Is any of the words in this part?
        public bool Any(byte[] b, int at, int length)
        {
            int[] t = table;
            for (int i = at, state = 0; i < at + length; i++)
            {
                state = t[(state << 8) | b[i]];
                if (state != 0 && ends[state] != null) return true;
            }
            return false;
        }

        static void Add(byte[] word, int id, List<int[]> next, List<List<int>> done)
        {
            int state = 0;
            foreach (byte c in word)
            {
                if (next[state][c] == 0) { next[state][c] = next.Count; next.Add(new int[256]); done.Add(new List<int>()); }
                state = next[state][c];
            }
            done[state].Add(id);
        }

        int Step(byte[] b, int count, int state, bool[] seen)
        {
            int[] t = table;
            for (int i = 0; i < count; i++)
            {
                state = t[(state << 8) | b[i]];
                if (state == 0) continue;
                int[] hit = ends[state];
                if (hit != null) foreach (int n in hit) seen[n] = true;
            }
            return state;
        }

        string Answer(bool[] seen)
        {
            for (int r = 0; r < names.Length; r++)
                if (groups[r].Length > 0 && Array.TrueForAll(groups[r], delegate(int[] g) { return Array.Exists(g, delegate(int w) { return w < 0 || seen[w]; }); })) return names[r];
            return "";
        }

        public string Find(byte[] bytes) { return Find(bytes, bytes.Length); }

        public string Find(byte[] bytes, int length)
        {
            bool[] seen = new bool[words];
            Step(bytes, length, 0, seen);
            return Answer(seen);
        }

        [ThreadStatic] static byte[] piece;

        // Read in pieces, so a large file needs no memory of its own.
        public string Find(string file)
        {
            if (piece == null) piece = new byte[1 << 18];
            bool[] seen = new bool[words];
            int state = 0;
            using (FileStream s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan))
                for (int n; (n = s.Read(piece, 0, piece.Length)) > 0; ) state = Step(piece, n, state, seen);
            return Answer(seen);
        }
    }
}
