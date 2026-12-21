using System;
using System.Collections.Generic;
using System.Linq;

namespace Spor
{
    /// <summary>
    /// Does a name look random? The character model of FenrisHub (fixlist/random_name_model.py; tables in resources/randomname.txt):
    /// learned from clean file names, it gives the cost in bits of each character. A name looks random when, on average per character,
    /// it costs at least 0.7 bits more than random characters of the kinds it uses would. NEW FILES uses it for new folders at the top
    /// of AppData and ProgramData. The flags keep the stricter Names.RandomScore: this model also finds abbreviations (G HUB).
    /// </summary>
    static class RandomName
    {
        const int MinLength = 5;
        internal const double Threshold = 0.7;
        const string Classes = "^lUds";   // start, lowercase, uppercase, digit, other
        const string Costs = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

        /// <summary>
        /// Cost per character of random characters, by the kinds used (bits: 1 lowercase, 2 uppercase, 4 digits, 8 other ASCII characters
        /// allowed in file names, 16 letters of other scripts): log2 of their number.
        /// </summary>
        static readonly double[] RandomCost =
        {
            0, 4.7, 4.7, 5.7, 3.32, 5.17, 5.17, 5.95, 4.58, 5.64, 5.64, 6.25, 5.09, 5.91, 5.91, 6.43,
            6.0, 6.49, 6.49, 6.86, 6.21, 6.64, 6.64, 6.98, 6.46, 6.83, 6.83, 7.13, 6.61, 6.95, 6.95, 7.23,
        };

        sealed class Model
        {
            public readonly Dictionary<char, char> Base = new Dictionary<char, char>();   // accented Latin letter -> its base letter
            public string Symbols;
            public double[] Letter, Case;
            public readonly HashSet<string> Clean = new HashSet<string>(Util.IC);
        }

        static readonly Lazy<Model> Loaded = new Lazy<Model>(Load);

        static Model Load()
        {
            var rows = Util.Embedded("Spor.randomname.txt").Split('\n').Select(l => l.TrimEnd('\r'))
                           .Where(l => l.Length > 0 && l[0] != '#').Select(l => l.Split(new[] { '\t' }, 2)).ToList();
            string One(string key) => rows.Single(r => r[0] == key)[1];
            double[] Bits(string key) => One(key).Select(ch => Costs.IndexOf(ch) / 4.0).ToArray();
            var m = new Model { Symbols = One("symbols"), Letter = Bits("letter-costs"), Case = Bits("case-costs") };
            string from = One("letters-from"), to = One("letters-to");
            for (int i = 0; i < from.Length; i++) m.Base[from[i]] = to[i];
            m.Clean.UnionWith(rows.Where(r => r[0] == "clean").Select(r => r[1]));
            return m;
        }

        /// <summary>(pure) Bits per character the text costs beyond random characters of its kinds; 0 for empty text.</summary>
        internal static double Randomness(string text)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            var m = Loaded.Value;
            int t1 = 0, t2 = 0, k1 = 0, k2 = 0, k3 = 0, kinds = 0;   // the symbols and classes before; 0 = "^", the start
            double cost = 0;
            foreach (var c in text)
            {
                var (symbol, kind) = Symbol(m.Base.TryGetValue(c, out var b) ? b : c);
                kinds |= kind;
                int t = m.Symbols.IndexOf(symbol);
                int k = Classes.IndexOf(char.IsDigit(c) ? 'd' : char.IsUpper(c) ? 'U' : char.IsLetter(c) ? 'l' : 's');
                cost += m.Case[((k1 * 5 + k2) * 5 + k3) * 5 + k];
                cost += char.IsDigit(c) ? 3.32 : m.Letter[(t1 * 35 + t2) * 35 + t];   // one of 10 digits, or a letter after the two before
                t1 = t2; t2 = t; k1 = k2; k2 = k3; k3 = k;
            }
            return cost / text.Length - RandomCost[kinds];
        }

        /// <summary>(pure) A character's symbol in the letter table and its kind (the bits of RandomCost).</summary>
        static (char Symbol, int Kind) Symbol(char c)
        {
            if (c >= 'a' && c <= 'z') return (c, 1);
            if (c >= 'A' && c <= 'Z') return (char.ToLowerInvariant(c), 2);
            if (char.IsDigit(c)) return ('.', 4);   // a word boundary for the letters around it
            if (" -_.".IndexOf(c) >= 0) return (c, 8);
            if ("(){}".IndexOf(c) >= 0) return ('(', 8);
            if (c == '&' || c == '+') return ('&', 8);
            return char.IsLetter(c) ? ('*', 16) : ('#', 8);
        }

        /// <summary>
        /// (pure) The whole text looks random. Never one under 5 characters or a known clean name. A file name's extension counts:
        /// drop it first.
        /// </summary>
        public static bool Looks(string text) =>
            text != null && text.Length >= MinLength && !Loaded.Value.Clean.Contains(text) && Randomness(text) >= Threshold;
    }
}
