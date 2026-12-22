package io.prodify.app.data

// Three-way merge by lines: spec/SYNC.md#three-way-merge. A line-for-line port of lcsMap and merge3 in src/app.js;
// keep the tie-breaking exactly as it is, or merges will differ between devices.
object Merge {
    /** For each line of a, the index of the line of b it's matched to by a longest common subsequence, or -1. */
    fun lcsMap(a: List<String>, b: List<String>): IntArray {
        val n = a.size
        val m = b.size
        val map = IntArray(n) { -1 }
        var p = 0
        while (p < n && p < m && a[p] == b[p]) { map[p] = p; p++ }
        var sa = n
        var sb = m
        while (sa > p && sb > p && a[sa - 1] == b[sb - 1]) { sa--; sb--; map[sa] = sb }
        val aa = a.subList(p, sa)
        val bb = b.subList(p, sb)
        val w = bb.size + 1
        val l = IntArray((aa.size + 1) * w)
        for (i in aa.size - 1 downTo 0) for (j in bb.size - 1 downTo 0) {
            l[i * w + j] = if (aa[i] == bb[j]) l[(i + 1) * w + j + 1] + 1 else maxOf(l[(i + 1) * w + j], l[i * w + j + 1])
        }
        var i = 0
        var j = 0
        while (i < aa.size && j < bb.size) {
            if (aa[i] == bb[j]) { map[p + i] = p + j; i++; j++ }
            else if (l[(i + 1) * w + j] >= l[i * w + j + 1]) i++
            else j++
        }
        return map
    }

    /** Merges this device's version (mine) and another's (theirs) of a text, given the version both started from. */
    fun merge3(base: String, mine: String, theirs: String): String {
        if (mine == base || mine == theirs) return theirs
        if (theirs == base) return mine
        val b = base.split('\n')
        val mi = mine.split('\n')
        val th = theirs.split('\n')
        val mm = lcsMap(b, mi)
        val tm = lcsMap(b, th)
        val out = mutableListOf<String>()
        var i = 0
        var m0 = 0
        var t0 = 0
        while (true) {
            var k = i
            while (k < b.size && !(mm[k] >= m0 && tm[k] >= t0)) k++
            val mk = if (k < b.size) mm[k] else mi.size
            val tk = if (k < b.size) tm[k] else th.size
            val bs = b.subList(i, k)
            val ms = mi.subList(m0, mk)
            val ts = th.subList(t0, tk)
            when {
                ms == bs -> out += ts
                ts == bs || ms == ts -> out += ms
                else -> { out += ms; out += ts.filter { it !in ms } }
            }
            if (k >= b.size) break
            out += b[k]
            i = k + 1
            m0 = mk + 1
            t0 = tk + 1
        }
        return out.joinToString("\n")
    }
}
