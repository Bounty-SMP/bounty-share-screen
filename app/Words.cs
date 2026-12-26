using System;
using System.Collections.Generic;
using System.IO;

namespace BountyLens
{
    // Looks for many words in one pass over the bytes (Aho-Corasick), however many words there are.
    // Every word is found written with one or with two bytes a letter.
    sealed class WordSearch
    {
        public readonly int Count;
        // The words use few different bytes, so a step only has room for those. A small table stays in the fast memory of the processor.
        readonly byte[] column = new byte[256]; readonly int shift;
        readonly int[] table; readonly int[][] ends;

        public WordSearch(IList<string> words)
        {
            Count = words.Count;
            int columns = 1; // column 0 is for all bytes that no word has
            foreach (string word in words)
                foreach (char c in word)
                    if (c < 256 && c > 0 && column[c] == 0) column[c] = (byte)columns++;
            if (column[0] == 0) column[0] = (byte)columns++; // between the letters of a wide word
            while (1 << shift < columns) shift++;
            int width = 1 << shift;

            List<int[]> next = new List<int[]> { new int[width] };
            List<List<int>> done = new List<List<int>> { null };
            for (int id = 0; id < words.Count; id++)
            {
                if (words[id].Length == 0 || !Fits(words[id])) continue;
                Add(words[id], 1, id, next, done);
                Add(words[id], 2, id, next, done);
            }

            table = new int[next.Count << shift];
            int[] fail = new int[next.Count];
            Queue<int> queue = new Queue<int>();
            for (int c = 0; c < width; c++) { table[c] = next[0][c]; if (next[0][c] != 0) queue.Enqueue(next[0][c]); }
            while (queue.Count > 0)
            {
                int state = queue.Dequeue();
                if (done[fail[state]] != null) (done[state] ?? (done[state] = new List<int>())).AddRange(done[fail[state]]);
                for (int c = 0; c < width; c++)
                {
                    int child = next[state][c], other = table[fail[state] << shift | c];
                    table[state << shift | c] = child == 0 ? other : child;
                    if (child == 0) continue;
                    fail[child] = other;
                    queue.Enqueue(child);
                }
            }
            ends = new int[next.Count][];
            for (int i = 0; i < next.Count; i++) if (done[i] != null) ends[i] = done[i].ToArray();
        }

        static bool Fits(string word) { foreach (char c in word) if (c > 255) return false; return true; }

        void Add(string word, int bytes, int id, List<int[]> next, List<List<int>> done)
        {
            int state = 0;
            for (int i = 0; i < word.Length * bytes - (bytes - 1); i++)
            {
                int c = column[i % bytes == 0 ? word[i / bytes] : 0];
                if (next[state][c] == 0) { next[state][c] = next.Count; next.Add(new int[1 << shift]); done.Add(null); }
                state = next[state][c];
            }
            (done[state] ?? (done[state] = new List<int>())).Add(id);
        }

        // For texts: capital letters count as small ones. The words themselves are written small.
        public WordSearch AnyCase()
        {
            for (int c = 'A'; c <= 'Z'; c++) column[c] = column[c + 32];
            return this;
        }

        // Is any of the words in this part?
        public bool Any(byte[] b, int at, int length)
        {
            for (int i = at, state = 0; i < at + length; i++)
            {
                state = table[state << shift | column[b[i]]];
                if (state != 0 && ends[state] != null) return true;
            }
            return false;
        }

        // Marks the words that are in these bytes. The answer is where to go on with the next piece.
        public int Step(byte[] b, int count, int state, bool[] seen)
        {
            int[] t = table; byte[] columns = column; int by = shift;
            for (int i = 0; i < count; i++)
            {
                state = t[state << by | columns[b[i]]];
                if (state == 0) continue;
                int[] hit = ends[state];
                if (hit != null) foreach (int n in hit) seen[n] = true;
            }
            return state;
        }
    }

    // A rule is a name and some groups, one per line. Every group needs one of its words (split by |).
    sealed class RuleSearch
    {
        readonly string[] names; readonly int[][][] groups; // rule, group, word numbers; -1: always there
        readonly WordSearch words;

        public RuleSearch(string[] rules)
        {
            Dictionary<string, int> known = new Dictionary<string, int>(StringComparer.Ordinal);
            List<string> all = new List<string>();
            names = new string[rules.Length]; groups = new int[rules.Length][][];
            for (int r = 0; r < rules.Length; r++)
            {
                string[] lines = rules[r].Split('\n');
                names[r] = lines[0]; groups[r] = new int[lines.Length - 1][];
                for (int g = 1; g < lines.Length; g++)
                    groups[r][g - 1] = Array.ConvertAll(lines[g].Split('|'), delegate(string word)
                    {
                        int id;
                        if (word.Length == 0) return -1;
                        if (!known.TryGetValue(word, out id)) { known[word] = id = all.Count; all.Add(word); }
                        return id;
                    });
            }
            words = new WordSearch(all);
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
            bool[] seen = new bool[words.Count];
            words.Step(bytes, length, 0, seen);
            return Answer(seen);
        }

        [ThreadStatic] static byte[] piece;

        public string Find(string file) { return Find(file, this)[0]; }

        // Read in pieces, so a large file needs no memory of its own. One read of the file serves all the lists.
        public static string[] Find(string file, params RuleSearch[] lists)
        {
            if (piece == null) piece = new byte[1 << 18];
            bool[][] seen = Array.ConvertAll(lists, delegate(RuleSearch l) { return new bool[l.words.Count]; });
            int[] state = new int[lists.Length];
            using (FileStream s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan))
                for (int n; (n = s.Read(piece, 0, piece.Length)) > 0; )
                    for (int i = 0; i < lists.Length; i++) state[i] = lists[i].words.Step(piece, n, state[i], seen[i]);
            string[] answers = new string[lists.Length];
            for (int i = 0; i < lists.Length; i++) answers[i] = lists[i].Answer(seen[i]);
            return answers;
        }
    }
}
