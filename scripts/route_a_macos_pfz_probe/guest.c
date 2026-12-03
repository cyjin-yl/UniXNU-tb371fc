/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * Self-owned queue checks. These run extracted commpage routines, not XNU.
 */
typedef unsigned long U;
typedef unsigned int W;
typedef struct { void *head, *tail; volatile W lock; W guard; } Head;
typedef struct { U before; void *next; U payload, after; } Node;
typedef struct { void *next; U guard; } Node0;
extern void _pfz_enqueue(Head *, void *, U);
extern void *_pfz_dequeue(Head *, U);
extern U _pfz_trylock_and_enqueue(Head *, void *, U, volatile W *);
extern U _pfz_trylock_and_dequeue(Head *, U, volatile W *);
extern U capture_trylock(U, U, U, U, U, U *, volatile W *);
volatile W pfz_loss_budget, pfz_inject_preemption;
volatile U pfz_preempt_count;
static U checks;

static void write0(const char *message) {
    register U x0 __asm__("x0") = 4;
    register U x1 __asm__("x1") = (U)message;
    __asm__ volatile("hlt #0xf000" : "+r"(x0), "+r"(x1) : : "memory");
}
static void number(U n) {
    char buffer[32];
    U i = sizeof(buffer) - 1;
    buffer[i] = 0;
    do { buffer[--i] = (char)('0' + n % 10); n /= 10; } while (n);
    write0(buffer + i);
}
__attribute__((noreturn)) static void finish(U code) {
    U block[2] = {0x20026, code};
    register U x0 __asm__("x0") = 0x20;
    register U x1 __asm__("x1") = (U)block;
    __asm__ volatile("hlt #0xf000" : "+r"(x0), "+r"(x1) : : "memory");
    for (;;) __asm__ volatile("wfe");
}
static void need(int condition, const char *message) {
    ++checks;
    if (!condition) { write0("FAIL "); write0(message); write0("\n"); finish(1); }
}
void *memset(void *p, int value, U size) {
    unsigned char *out = p;
    for (U i = 0; i < size; ++i) out[i] = (unsigned char)value;
    return p;
}
static void state(const U observations[3]) {
    need(observations[0] == 0xa0000000, "private helper NZCV");
    need(observations[1] == 0x1357, "private helper x15");
    need(observations[2] != 0, "private helper left an exclusive reservation");
}
static U enq(Head *head, Node *node, U observations[3]) {
    return capture_trylock((U)_pfz_trylock_and_enqueue, (U)head, (U)node, 8,
                           (U)&head->lock, observations, &head->lock);
}
static U deq(Head *head, U observations[3]) {
    return capture_trylock((U)_pfz_trylock_and_dequeue, (U)head, 8,
                           (U)&head->lock, 0, observations, &head->lock);
}
int main(void) {
    Head head = {0, 0, 0, 0xa5a5};
    Node node = {0x1234, 0, 55, 0xabcd};
    U observations[3];
    need(deq(&head, observations) == 0, "empty private dequeue"); state(observations);
    need(enq(&head, &node, observations) == 0, "private enqueue"); state(observations);
    need(head.head == &node && head.tail == &node && head.lock == 0, "private enqueue state");
    need(deq(&head, observations) == (U)&node, "private dequeue"); state(observations);
    need(!head.head && !head.tail && !head.lock && !node.next, "private dequeue state");
    head.lock = 7;
    need(enq(&head, &node, observations) == (U)-1, "held enqueue must fail"); state(observations);
    need(!head.head && !head.tail && head.lock == 7 && !node.next, "held enqueue mutated queue");
    need(deq(&head, observations) == (U)-1, "held dequeue must fail"); state(observations);
    need(!head.head && !head.tail && head.lock == 7, "held dequeue mutated queue");
    head.lock = 0;
#if INJECT_LOSS
    pfz_loss_budget = 1;
    need(enq(&head, &node, observations) == (U)-1, "lost reservation enqueue"); state(observations);
    need(!pfz_loss_budget && !head.head && !head.tail && !head.lock, "lost enqueue mutated queue");
    _pfz_enqueue(&head, &node, 8);
    pfz_loss_budget = 1;
    need(deq(&head, observations) == (U)-1, "lost reservation dequeue"); state(observations);
    need(!pfz_loss_budget && head.head == &node && head.tail == &node && !head.lock,
         "lost dequeue mutated queue");
    need(_pfz_dequeue(&head, 8) == &node, "recover after private lost reservation");
    pfz_inject_preemption = 1;
    pfz_loss_budget = 3;
    _pfz_enqueue(&head, &node, 8);
    need(!pfz_loss_budget && head.head == &node && head.tail == &node, "public enqueue retries");
    need(pfz_preempt_count == 3, "public enqueue delayed-preemption path");
    pfz_loss_budget = 2;
    need(_pfz_dequeue(&head, 8) == &node && !pfz_loss_budget, "public dequeue retries");
    need(pfz_preempt_count == 5, "public dequeue delayed-preemption path");
    pfz_inject_preemption = 0;
#endif
    Node nodes[32];
    for (U round = 0; round < 16; ++round) {
        need(_pfz_dequeue(&head, 8) == 0, "empty public dequeue");
        for (U i = 0; i < 32; ++i) {
            nodes[i].before = 0xfeed;
            nodes[i].after = 0xbeef;
            nodes[i].payload = round * 32 + i;
            nodes[i].next = (void *)0xbad0;
            _pfz_enqueue(&head, &nodes[i], 8);
            need(head.head == &nodes[0] && head.tail == &nodes[i] && !head.lock,
                 "public enqueue topology");
            need(!nodes[i].next, "public enqueue clears new link");
        }
        for (U i = 0; i < 32; ++i) {
            Node *p = _pfz_dequeue(&head, 8);
            need(p == &nodes[i] && p->payload == round * 32 + i, "FIFO order / exactly once");
            need(!p->next && p->before == 0xfeed && p->after == 0xbeef, "dequeue link / node guards");
            need(!head.lock && head.guard == 0xa5a5, "queue lock / guard");
        }
        need(!head.head && !head.tail, "last dequeue clears head and tail");
    }
    Node0 first = {(void *)0xbad0, 12}, second = {(void *)0xbad0, 34};
    _pfz_enqueue(&head, &first, 0);
    _pfz_enqueue(&head, &second, 0);
    need(_pfz_dequeue(&head, 0) == &first && !first.next, "zero link offset first");
    need(_pfz_dequeue(&head, 0) == &second && !second.next, "zero link offset second");
    need(!head.head && !head.tail && first.guard == 12 && second.guard == 34, "zero-offset guards");
    need(node.before == 0x1234 && node.payload == 55 && node.after == 0xabcd, "private node guards");
    write0("PFZ_CHECKS="); number(checks); write0(" PASS\n");
    finish(0);
}
