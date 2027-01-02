"""Host-side regression for the driver's ordinary cached scan result contract."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PREAMBLE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>

struct ieee80211_node { void *ni_chan; int marker; struct ieee80211_node *next; };
struct ieee80211com { struct ieee80211_node *ic_tree; };
struct tbw_network { int marker; };
static struct ieee80211com *card;
static bool powered, pending;
static unsigned descriptions;
static int valid_channel, any_channel;
#define IEEE80211_CHAN_ANYC (&any_channel)
#define RBT_FOREACH(node, tree, root) \
    for ((node) = *(root); (node) != 0; (node) = (node)->next)

int tbw_powered(void) { return card && powered; }
int tbw_scanning(void) { return pending; }
static void describe(struct ieee80211com *ic, struct ieee80211_node *ni,
                     struct tbw_network *network) {
    assert(ic == card);
    ++descriptions;
    network->marker = ni->marker;
}
'''
MAIN = r'''
static void expect_error(uint32_t index, int expected) {
    struct tbw_network output = {.marker = -1};
    const unsigned before = descriptions;
    assert(tbw_network(index, &output) == expected);
    assert(output.marker == -1 && descriptions == before);
}

int main(void) {
    struct ieee80211com device = {0};
    struct ieee80211_node second = {&valid_channel, 22, 0};
    struct ieee80211_node first = {&valid_channel, 11, &second};
    struct ieee80211_node invalid = {IEEE80211_CHAN_ANYC, 99, &first};
    struct ieee80211_node absent = {0, 98, &invalid};
    struct tbw_network output = {-1};

    expect_error(0, ENXIO);
    card = &device;
    expect_error(0, ENXIO);
    powered = true;
    pending = true;
    expect_error(0, EBUSY);
    pending = false;
    expect_error(0, ENOENT);    /* genuinely empty cache */
    device.ic_tree = &absent;
    assert(tbw_network(0, &output) == 0 && output.marker == 11);
    assert(tbw_network(1, &output) == 0 && output.marker == 22);
    expect_error(2, ENOENT);    /* list exhausted */
    pending = true;
    expect_error(0, EBUSY);     /* don't expose stale data mid-scan */
    pending = false;
    powered = false;
    expect_error(0, ENXIO);     /* don't expose stale data while off */
    assert(descriptions == 2);
    return 0;
}
'''

class TestWifiCachedResults(unittest.TestCase):
    def test_internal_cached_results(self):
        cc = os.environ.get("CC", "cc")
        if not shutil.which(cc):
            self.skipTest("host C compiler unavailable")
        source = (ROOT / "package/QcaWifi/Shim.c").read_text()
        # Compile the actual ordinary cache-enumeration function, not a duplicate.
        match = re.search(
            r"^int tbw_network\(uint32_t index, struct tbw_network \*network\)"
            r"\n\{.*?^\}", source, re.M | re.S,
        )
        self.assertIsNotNone(match, "cached result function no longer found")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            fixture = path / "results.c"
            binary = path / "results"
            fixture.write_text(PREAMBLE + match.group(0) + MAIN)
            subprocess.run(
                [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
                 str(fixture), "-o", str(binary)],
                check=True, timeout=30,
            )
            subprocess.run([str(binary)], check=True, timeout=5)


if __name__ == "__main__":
    unittest.main()
