/* The FMan sysfs KeyGen and policer dumps, the host-command transport whose
 * commands drive the same indirect access registers, and KeyGen's wait for
 * an access, all run as production code. Registers, spinlocks, delays and
 * QMan are modelled: the FMan controller loads and stores the window for a
 * command as the CPU does for a dump, so the model fails any selection the
 * CPU makes while a command is inside the port, and any wait for an access
 * that has no bound. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define __CORE_EXT_H
#define CORE_MemoryBarrier() ((void)0)
#define SINGLE_DEPTH_NESTING 1
#define __ERR_MODULE__ MODULE_FM_PCD
#include "fm_pcd.h"
#include "fm_hc.h"
#include "fm_kg.h"
#include "fm_plcr.h"
#include "fsl_fman_kg.h"
#undef ASSERT_COND
#undef REPORT_ERROR
#undef RETURN_ERROR
#undef DBG
#define ASSERT_COND assert
#define REPORT_ERROR(level, err, msg) ((void)0)
#define RETURN_ERROR(level, err, msg) return ERROR_CODE(err)
#define pr_info(...) ((void)0)
#define pr_warn(...) ((void)0)
#define dump_stack() ((void)0)
#define DBG(level, msg) ((void)0)
static unsigned long jiffies;
static uint32_t jiffies_to_msecs(unsigned long j) { return j * 4; }

/* Spinlocks: each held or not, interrupts off while any is, and the longest
 * stretch with them off on the modelled clock. */
typedef struct { bool held; } spinlock_t;
static unsigned irqs_off;
static uint64_t now_us, off_since, longest_off;
static void take(spinlock_t *l)
{
    assert(l && !l->held);
    l->held = true;
    if (!irqs_off++) off_since = now_us;
}
static void give(spinlock_t *l)
{
    assert(l && l->held && irqs_off);
    l->held = false;
    if (!--irqs_off && now_us - off_since > longest_off) longest_off = now_us - off_since;
}
#define spin_lock_irqsave(l, f) do { take(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { assert(!(f)); give(l); } while (0)
uint32_t XX_LockIntrSpinlock(t_Handle p) { take(p); return 0; }
uint32_t XX_LockIntrSpinlockNested(t_Handle p, int subclass)
{ assert(subclass == SINGLE_DEPTH_NESTING); take(p); return 0; }
void XX_UnlockIntrSpinlock(t_Handle p, uint32_t flags) { assert(!flags); give(p); }
void XX_Print(char *format, ...) { assert(!"unexpected SDK assertion"); }
void XX_Exit(int status) { assert(!"unexpected SDK exit"); }
physAddress_t XX_VirtToPhys(void *p) { return (uintptr_t)p; }
void *XX_PhysToVirt(physAddress_t p) { return (void *)(uintptr_t)p; }
/* Every command here is answered before its enqueue returns: its sender never
 * waits, and would sleep, never spin, with interrupts on. */
void XX_UDelay(uint32_t usecs) { assert(!"the sender spun for its answer"); }
typedef struct { int unused; } wait_queue_head_t;
static unsigned long msecs_to_jiffies(unsigned int ms) { return ms / 4; }
#define might_sleep() assert(!irqs_off)
#define wake_up(wq) ((void)(wq))
#define wait_event_timeout(wq, condition, timeout) \
    ((condition) ? 1L : (assert(!"a host command waited for its answer"), 0L))

/* Reads of an action register since the last delay: a poll that never
 * delays has no bound in time either. */
static unsigned spins;
static void udelay(unsigned long us) { now_us += us; spins = 0; }
#define mb() ((void)0)
/* A reader that sleeps may be where an answer comes in. */
static unsigned sleeps;
static void (*on_sleep)(void);
static void usleep_range(unsigned long min, unsigned long max)
{
    assert(!irqs_off && min && min <= max);
    now_us += min;
    sleeps++;
    if (on_sleep) on_sleep();
}
#define PAGE_SIZE 4096
#define READ_ONCE(x) (x)
typedef uint64_t phys_addr_t;
/* Every line a dump prints is made once the locks are given back, so other
 * CPUs' commands never wait on the text. The dumps print no address, so a
 * production use of the kernel's translation fails to build here. */
#define snprintf(...) \
    (assert(!irqs_off && "a dump formatted with interrupts off"), snprintf(__VA_ARGS__))

static spinlock_t kg_lock, plcr_lock, hc_lock;
/* KeyGen's init makes its lock first; what follows is modelled by its
 * result, and a failed init frees the lock. */
static t_Error kg_init_result;
static bool kg_lock_freed;
t_Handle XX_InitSpinlock(void) { kg_lock_freed = false; return &kg_lock; }
void XX_FreeSpinlock(t_Handle p) { assert(p == &kg_lock && !kg_lock.held); kg_lock_freed = true; }
static t_Error KgInitMaster(t_FmPcd *p) { return kg_init_result; }
static t_Error KgInitGuest(t_FmPcd *p) { assert(!"a guest partition"); return E_OK; }

static struct fman_kg_regs kg_regs;
static t_FmPcdPlcrRegs plcr_regs;
static uint32_t ioread32be(const volatile void *addr);
static void iowrite32be(uint32_t value, volatile void *addr);
#include "dump_hc_layout.inc"
#include "dump_macros.inc"
#include "dump_production.inc"

static t_FmPcd pcd;
static t_FmPcdKg kg;
static t_FmPcdPlcr plcr;
static t_FmHc hc;
static t_HcFrame frames[HC_CMD_POOL_SIZE];

/* How the engines take an access: complete it at once, loading the window
 * with the entry it names; refuse it (KeyGen's ERR, for one port entry); or
 * never complete it, GO staying set -- from the start, or once the given
 * number of accesses have completed. An access already running when a dump
 * starts keeps the policer's GO set until plcr_busy_until. */
static bool kg_wedged, plcr_wedged;
static int kg_wedge_after = -1, kg_refuse = -1;
static uint64_t plcr_busy_until;
/* While a dump runs it holds the window's HW spinlock and writes nothing but
 * an action register. */
static bool in_dump;
static unsigned kg_accesses, plcr_accesses;

/* Each word of a loaded window names the access that loaded it: 0xa5 (KeyGen)
 * or 0x5a (policer), the entry the action register selects, the word. */
static void fill(volatile uint32_t *window, unsigned words, uint32_t tag, uint32_t entry)
{
    for (unsigned i = 0; i < words; i++) window[i] = tag | entry | i << 8;
}
static void kg_access(uint32_t action)
{
    assert(!HcOutstanding(&hc) && "KeyGen's action register written with a host command in flight");
    assert(!(kg_regs.fmkg_ar & FM_KG_KGAR_GO) && "KeyGen's action register written while an access ran");
    assert(!in_dump || (kg_lock.held && hc_lock.held));
    kg_accesses++;
    if (kg_wedge_after >= 0 && !kg_wedge_after--) kg_wedged = true;
    if (kg_wedged) {
        kg_regs.fmkg_ar = action;
        return;
    }
    /* A scheme or classification plan group by number, a port by its ID. */
    fill(kg_regs.fmkg_indirect, 63, 0xa5000000, action & 0x00ff003f);
    kg_regs.fmkg_ar = action & ~FM_KG_KGAR_GO;
    if ((action & FM_PCD_KG_KGAR_SEL_PORT_ENTRY) && (int)(action & 0x3f) == kg_refuse)
        kg_regs.fmkg_ar |= FM_PCD_KG_KGAR_ERR;
}
static void plcr_access(uint32_t action)
{
    assert(!HcOutstanding(&hc) && "the policer's action register written with a host command in flight");
    assert(!(plcr_regs.fmpl_par & FM_PCD_PLCR_PAR_GO) && "the policer's action register written while an access ran");
    assert(!in_dump || (plcr_lock.held && hc_lock.held));
    plcr_accesses++;
    if (plcr_wedged) {
        plcr_regs.fmpl_par = action;
        return;
    }
    fill((volatile uint32_t *)&plcr_regs.profileRegs, 16, 0x5a000000, action & 0x00ff0000);
    plcr_regs.fmpl_par = action & ~FM_PCD_PLCR_PAR_GO;
}
static uint32_t ioread32be(const volatile void *addr)
{
    if (addr == &kg_regs.fmkg_ar || addr == &plcr_regs.fmpl_par)
        assert(++spins < 100000 && "an action register polled without a bound");
    if (addr == &plcr_regs.fmpl_par && !plcr_wedged && now_us >= plcr_busy_until)
        plcr_regs.fmpl_par &= ~FM_PCD_PLCR_PAR_GO;
    return *(const volatile uint32_t *)addr;
}
static void iowrite32be(uint32_t value, volatile void *addr)
{
    if (addr == &kg_regs.fmkg_ar)
        kg_access(value);
    else if (addr == &plcr_regs.fmpl_par)
        plcr_access(value);
    else {
        assert(!in_dump && "a dump wrote a register it only reads");
        *(volatile uint32_t *)addr = value;
    }
}

static void quiet(void)
{
    assert(!irqs_off && !kg_lock.held && !plcr_lock.held && !hc_lock.held);
}
static void setup(void)
{
    pcd.p_FmPcdKg = &kg;
    pcd.p_FmPcdPlcr = &plcr;
    pcd.h_Hc = &hc;
    kg.p_FmPcdKgRegs = &kg_regs;
    kg.p_IndirectAccessRegs = (u_FmPcdKgIndirectAccessRegs *)kg_regs.fmkg_indirect;
    kg.h_HwSpinlock = &kg_lock;
    plcr.p_FmPcdPlcrRegs = &plcr_regs;
    plcr.h_HwSpinlock = &plcr_lock;
    hc.h_Spinlock = &hc_lock;
    hc.h_FmPcd = &pcd;
    hc.usageAllowed = true;
    for (unsigned n = 0; n < HC_CMD_POOL_SIZE; n++) {
        hc.seqNum[n] = n;
        hc.p_Frm[n] = &frames[n];
    }
}

static char *find(char *buf, uint32_t value)
{
    char text[16];
    snprintf(text, sizeof(text), "0x%08x", value);
    return strstr(buf, text);
}
static void every_dump_reads(void)
{
    static char buf[PAGE_SIZE];
    unsigned kg_before = kg_accesses, plcr_before = plcr_accesses;
    uint8_t port;

    in_dump = true;
    memset(buf, 0, sizeof(buf));
    assert(fm_dump_scheme(&pcd, 5, buf, 0) > 0);
    assert(strstr(buf, "Scheme 5") && find(buf, 0xa5050000) && find(buf, 0xa5050100));
    memset(buf, 0, sizeof(buf));
    assert(fm_dump_cls_plan(&pcd, 3, buf, 0) > 0);
    assert(strstr(buf, "ClsPlan 3") && find(buf, 0xa5030000) && find(buf, 0xa5030700));
    memset(buf, 0, sizeof(buf));
    assert(fm_kg_pe_dump_regs(&pcd, buf, 0) > 0);
    SW_PORT_INDX_TO_HW_PORT_ID(port, 0);
    assert(find(buf, 0xa5000000 | port) && find(buf, 0xa5000100 | port));
    memset(buf, 0, sizeof(buf));
    assert(fm_profile_dump_regs(&pcd, 7, buf, 0) > 0);
    assert(strstr(buf, "Profile 7") && find(buf, 0x5a070000) && find(buf, 0x5a070f00));
    in_dump = false;
    assert(kg_accesses == kg_before + 2 + FM_MAX_NUM_OF_PORTS && plcr_accesses == plcr_before + 1);
    quiet();
}
/* Another CPU's dumps, while a command is inside the port: each is refused
 * without a register touched, and leaves nothing held. */
static void every_dump_refuses(void)
{
    static char buf[PAGE_SIZE];
    unsigned kg_before = kg_accesses, plcr_before = plcr_accesses;

    in_dump = true;
    assert(fm_dump_scheme(&pcd, 5, buf, 0) == -EBUSY);
    assert(fm_dump_cls_plan(&pcd, 3, buf, 0) == -EBUSY);
    assert(fm_kg_pe_dump_regs(&pcd, buf, 0) == -EBUSY);
    assert(fm_profile_dump_regs(&pcd, 7, buf, 0) == -EBUSY);
    in_dump = false;
    assert(kg_accesses == kg_before && plcr_accesses == plcr_before);
    quiet();
}

/* QMan: the command is the controller's from here until its answer, which
 * comes before the enqueue returns. */
static unsigned commands;
static t_Error enqueue(t_Handle arg, void *descriptor)
{
    assert(arg == &hc);
    quiet();
    assert(HcOutstanding(&hc) == 1);
    commands++;
    every_dump_refuses();
    FmHcTxConf(&hc, descriptor);
    return E_OK;
}

/* A command sent and not yet answered, as EnQFrm() leaves one. */
static t_DpaaFD in_flight_fd;
static t_HcFrame *in_flight_frame;
static uint32_t in_flight_seq;
static void send_unanswered(void)
{
    in_flight_frame = GetBuf(&hc, &in_flight_seq);
    assert(in_flight_frame);
    memset(in_flight_frame, 0, sizeof(*in_flight_frame));
    in_flight_frame->commandSequence = in_flight_seq;
    memset(&in_flight_fd, 0, sizeof(in_flight_fd));
    DPAA_FD_SET_ADDR(&in_flight_fd, in_flight_frame);
    hc.bufState[in_flight_seq] = e_HC_BUF_IN_FLIGHT;
}
static void answer(void)
{
    FmHcTxConf(&hc, &in_flight_fd);
}
static void answer_and_return(void)
{
    answer();
    PutBuf(&hc, in_flight_frame, in_flight_seq);
    on_sleep = NULL;
}

static void dumps_run_between_commands(void)
{
    every_dump_reads();
    /* A command in flight: the dumps are refused (in enqueue()), and once it
     * is answered they read again. */
    assert(FmHcPcdSync(&hc) == E_OK && commands == 1);
    assert(!hc.nextSeqNumLocation);
    every_dump_reads();
}
static void a_timed_out_command_holds_them_off_until_answered(void)
{
    /* Its caller has given up and returned the frame; the controller may
     * still be running it. */
    send_unanswered();
    hc.timedOut[in_flight_seq] = true;
    PutBuf(&hc, in_flight_frame, in_flight_seq);
    assert(hc.bufState[in_flight_seq] == e_HC_BUF_ORPHANED);
    every_dump_refuses();
    answer();
    assert(!hc.nextSeqNumLocation && !hc.timedOut[in_flight_seq]);
    every_dump_reads();
}
static void the_reader_waits_for_the_window(void)
{
    static char buf[PAGE_SIZE];
    unsigned slept = sleeps, before = kg_accesses;

    /* Answered while the reader sleeps: it reads on its next try. */
    send_unanswered();
    on_sleep = answer_and_return;
    in_dump = true;
    assert(fm_dump_between_hc(fm_dump_scheme, &pcd, 5, buf, 0) > 0);
    assert(sleeps == slept + 1 && kg_accesses == before + 1 && find(buf, 0xa5050000));
    assert(fm_dump_between_hc(fm_kg_pe_dump, &pcd, 0, buf, 0) > 0);
    assert(sleeps == slept + 1 && kg_accesses == before + 1 + FM_MAX_NUM_OF_PORTS);
    in_dump = false;
    quiet();

    /* Never answered: the reader is told so, after a while, having touched
     * nothing. */
    send_unanswered();
    slept = sleeps;
    before = plcr_accesses;
    uint64_t start = now_us;
    in_dump = true;
    assert(fm_dump_between_hc(fm_profile_dump_regs, &pcd, 7, buf, 0) == -EBUSY);
    in_dump = false;
    assert(sleeps - slept > 1 && now_us - start <= 1000000 && plcr_accesses == before);
    quiet();
    answer_and_return();
    assert(!hc.nextSeqNumLocation);
}

/* An engine that never completes an access: each dump gives up within a
 * bound, with interrupts off no longer than it, and leaves nothing held. */
static void a_wedged_keygen_does_not_hold_the_cpu(void)
{
    static char buf[PAGE_SIZE];
    unsigned before = kg_accesses;

    kg_wedged = true;
    longest_off = 0;
    in_dump = true;
    assert(fm_dump_scheme(&pcd, 5, buf, 0) >= 0 && kg_accesses == before + 1);
    /* Still running: no later access is started under it. */
    assert(fm_dump_cls_plan(&pcd, 3, buf, 0) >= 0 && kg_accesses == before + 1);
    assert(fm_kg_pe_dump_regs(&pcd, buf, 0) >= 0 && kg_accesses == before + 1);
    in_dump = false;
    assert(longest_off > 0 && longest_off <= 2 * FM_KG_AR_WAIT_US);
    quiet();
    kg_wedged = false;
    kg_regs.fmkg_ar = 0;

    /* Wedged part-way through the ports: the dump stops there. */
    before = kg_accesses;
    kg_wedge_after = 3;
    in_dump = true;
    assert(fm_kg_pe_dump_regs(&pcd, buf, 0) >= 0 && kg_accesses == before + 4);
    in_dump = false;
    quiet();
    kg_wedged = false;
    kg_wedge_after = -1;
    kg_regs.fmkg_ar = 0;
    every_dump_reads();
}
static void a_wedged_policer_does_not_hold_the_cpu(void)
{
    static char buf[PAGE_SIZE];
    unsigned before = plcr_accesses;

    /* Never completing the dump's own access. */
    plcr_wedged = true;
    longest_off = 0;
    in_dump = true;
    assert(fm_profile_dump_regs(&pcd, 7, buf, 0) >= 0 && plcr_accesses == before + 1);
    /* An access still running: none is started under it. */
    assert(fm_profile_dump_regs(&pcd, 7, buf, 0) >= 0 && plcr_accesses == before + 1);
    in_dump = false;
    assert(longest_off > 0 && longest_off <= 1000);
    quiet();
    plcr_wedged = false;

    /* One already running that completes in a while: waited for, then the
     * dump's own. */
    plcr_regs.fmpl_par = FM_PCD_PLCR_PAR_GO;
    plcr_busy_until = now_us + 30;
    in_dump = true;
    memset(buf, 0, sizeof(buf));
    assert(fm_profile_dump_regs(&pcd, 7, buf, 0) > 0 && plcr_accesses == before + 2);
    assert(find(buf, 0x5a070000));
    in_dump = false;
    quiet();
    every_dump_reads();
}

/* Init clears every port's bindings: a port entry KeyGen refuses is no
 * failure (none was before), one it never completes fails init within the
 * bound instead of hanging the CPU. */
static void init_clears_every_port_within_a_bound(void)
{
    unsigned before = kg_accesses;

    kg_refuse = 5;
    assert(fman_kg_init(&kg_regs, 0, 0) == 0);
    assert(kg_accesses == before + 2 * FMAN_MAX_NUM_OF_HW_PORTS);
    kg_refuse = -1;

    before = kg_accesses;
    kg_wedge_after = 7;
    uint64_t start = now_us;
    assert(fman_kg_init(&kg_regs, 0, 0) == -ETIMEDOUT);
    assert(kg_accesses == before + 8 && now_us - start <= 2 * FM_KG_AR_WAIT_US);
    kg_wedged = false;
    kg_wedge_after = -1;
    kg_regs.fmkg_ar = 0;
    quiet();
}

/* A window whose lock is not there -- its init not run yet, or failed and
 * the lock freed, the PCD published all the while -- is refused, nothing
 * touched, and the reader is told at once. */
static void a_window_without_its_lock_is_refused(void)
{
    static char buf[PAGE_SIZE];
    unsigned kg_before = kg_accesses, plcr_before = plcr_accesses, slept = sleeps;

    kg_init_result = E_TIMEOUT;
    assert(KgInit(&pcd) != E_OK && kg_lock_freed && !kg.h_HwSpinlock);
    plcr.h_HwSpinlock = NULL;
    in_dump = true;
    assert(fm_dump_scheme(&pcd, 5, buf, 0) == -ENODEV);
    assert(fm_dump_cls_plan(&pcd, 3, buf, 0) == -ENODEV);
    assert(fm_kg_pe_dump_regs(&pcd, buf, 0) == -ENODEV);
    assert(fm_profile_dump_regs(&pcd, 7, buf, 0) == -ENODEV);
    assert(fm_dump_between_hc(fm_dump_scheme, &pcd, 5, buf, 0) == -ENODEV && sleeps == slept);
    in_dump = false;
    assert(kg_accesses == kg_before && plcr_accesses == plcr_before);
    quiet();

    kg_init_result = E_OK;
    assert(KgInit(&pcd) == E_OK && kg.h_HwSpinlock == &kg_lock && !kg_lock_freed);
    plcr.h_HwSpinlock = &plcr_lock;
    every_dump_reads();
}

/* A dump that reaches the end of the page: every line macro, from wherever
 * the dump stands, leaves the length within the page -- at PAGE_SIZE - 2 once
 * it is full -- so the next line's snprintf() is never handed a size past
 * what is left (a negative one, wrapped). The page carries a guard byte the
 * lines must not reach. */
struct dump_regs { uint32_t a_register_with_a_long_enough_name; };
static char page[PAGE_SIZE + 1];
static int page_from(int n)
{
    memset(page, 'x', sizeof(page));
    return n;
}
static void page_kept(int n, const char *macro)
{
    if (n < 0 || n > PAGE_SIZE - 2 || page[PAGE_SIZE] != 'x')
        fprintf(stderr, "%s left the length at %d of %d\n", macro, n, PAGE_SIZE);
    assert(n >= 0 && n <= PAGE_SIZE - 2 && page[PAGE_SIZE] == 'x');
}
static void dump_lines_stay_in_the_page(void)
{
    static const char long_line[] =
        "a line longer than the room the bound leaves at the end of the page, "
        "as a title or a free-form line can be";
    struct dump_regs regs = { 0x12345678 }, *p = &regs;
    /* The name the macros' page-full message writes through. */
    char *buf = page;
    int n, i;

    for (n = page_from(0), i = 0; i < 2 * PAGE_SIZE / 32; i++) {
        FM_DMP_V32(buf, n, p, a_register_with_a_long_enough_name);
        page_kept(n, "FM_DMP_V32");
    }
    assert(n == PAGE_SIZE - 2 && strstr(&page[PAGE_SIZE - 80], "reached PAGE_SIZE"));
    for (n = page_from(0), i = 0; i < 2 * PAGE_SIZE / 16; i++) {
        FM_DMP_MEM_32(buf, n, p, a_register_with_a_long_enough_name);
        page_kept(n, "FM_DMP_MEM_32");
    }
    assert(n == PAGE_SIZE - 2);
    for (i = 0; i <= 148; i++) {
        n = page_from(PAGE_SIZE - 150 + i);
        FM_DMP_LN(buf, n, "%s\n", long_line);
        page_kept(n, "FM_DMP_LN");
        n = page_from(PAGE_SIZE - 150 + i);
        FM_DMP_TITLE(buf, n, p, "%s", long_line);
        page_kept(n, "FM_DMP_TITLE");
        n = page_from(PAGE_SIZE - 150 + i);
        FM_DMP_SUBTITLE(buf, n, "%s", long_line);
        page_kept(n, "FM_DMP_SUBTITLE");
    }
}

int main(void)
{
    dump_lines_stay_in_the_page();
    setup();
    hc.f_QmEnqueue = enqueue;
    hc.h_QmArg = &hc;
    dumps_run_between_commands();
    a_timed_out_command_holds_them_off_until_answered();
    the_reader_waits_for_the_window();
    a_wedged_keygen_does_not_hold_the_cpu();
    a_wedged_policer_does_not_hold_the_cpu();
    init_clears_every_port_within_a_bound();
    a_window_without_its_lock_is_refused();
    puts("fm dump: ok");
    return 0;
}
