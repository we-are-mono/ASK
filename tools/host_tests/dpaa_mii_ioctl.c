/* Exercise the production DPAA ioctl dispatcher. */

#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <errno.h>
#include <linux/sockios.h>

/* Model the private PTP command range. */
#define PTP_ENBL_TXTS_IOCTL SIOCDEVPRIVATE
#define PTP_CLEANUP_TS (SIOCDEVPRIVATE + 11)

struct phy_device {
    int unused;
};

struct ifreq {
    int unused;
};

struct tsu {
    bool valid;
};

struct dpa_priv_s {
    struct tsu *tsu;
};

struct net_device {
    bool running;
    struct phy_device *phydev;
    struct dpa_priv_s priv;
};

enum handler {
    NONE,
    MII,
    TS,
    PTP,
};

static struct phy_device phy;
static struct ifreq request;
static struct tsu timer = { .valid = true };

static struct net_device device = {
    .running = true,
    .phydev = &phy,
    .priv = { .tsu = &timer },
};

static int phy_result;
static int calls;
static int last_cmd;
static int failures;
static enum handler called;

static bool netif_running(struct net_device *dev)
{
    return dev->running;
}

static void record_call(enum handler handler,
                        struct ifreq *rq, int cmd)
{
    assert(rq == &request);
    calls++;
    called = handler;
    last_cmd = cmd;
}

static int phy_mii_ioctl(struct phy_device *phydev,
                         struct ifreq *rq, int cmd)
{
    assert(phydev == &phy);
    record_call(MII, rq, cmd);
    return phy_result;
}

#ifdef CONFIG_FSL_DPAA_TS
static int dpa_ts_ioctl(struct net_device *dev,
                        struct ifreq *rq, int cmd)
{
    assert(dev == &device);
    record_call(TS, rq, cmd);
    return -EFAULT;
}
#endif

#ifdef CONFIG_FSL_DPAA_1588
static struct dpa_priv_s *netdev_priv(struct net_device *dev)
{
    return &dev->priv;
}

static int dpa_ioctl_1588(struct net_device *dev,
                          struct ifreq *rq, int cmd)
{
    assert(dev == &device);
    record_call(PTP, rq, cmd);
    return -ERANGE;
}
#endif

#include "dpaa_mii_ioctl_production.inc"

static void expect(const char *name, int cmd, int ret,
                   enum handler handler)
{
    int actual;

    calls = 0;
    called = NONE;
    last_cmd = 0;

    actual = dpa_ioctl(&device, &request, cmd);

    if (actual != ret ||
        called != handler ||
        calls != (handler != NONE) ||
        (handler != NONE && last_cmd != cmd)) {
        printf("FAIL: %s: ret=%d expected=%d "
               "handler=%d expected=%d calls=%d\n",
               name, actual, ret, called, handler, calls);
        failures++;
    }
}

int main(void)
{
    const int commands[] = {
        SIOCGMIIPHY,
        SIOCGMIIREG,
        SIOCSMIIREG,
    };

    const char *names[] = {
        "SIOCGMIIPHY",
        "SIOCGMIIREG",
        "SIOCSMIIREG",
    };

    for (unsigned int i = 0;
         i < sizeof(commands) / sizeof(commands[0]); i++) {
        phy_result = 0;
        expect(names[i], commands[i], 0, MII);

        phy_result = -EIO;
        expect(names[i], commands[i], -EIO, MII);

        device.running = false;
        expect(names[i], commands[i], -EINVAL, NONE);
        device.running = true;

        device.phydev = NULL;
        expect(names[i], commands[i], -EINVAL, NONE);
        device.phydev = &phy;
    }

    expect("unsupported ioctl", SIOCGIFADDR, -EINVAL, NONE);
    expect("below PTP range", PTP_ENBL_TXTS_IOCTL - 1, -EINVAL, NONE);
    expect("above PTP range", PTP_CLEANUP_TS + 1, -EINVAL, NONE);

#ifdef CONFIG_FSL_DPAA_TS
    expect("timestamp ioctl", SIOCSHWTSTAMP, -EFAULT, TS);
#else
    expect("timestamp disabled", SIOCSHWTSTAMP, -EINVAL, NONE);
#endif

#ifdef CONFIG_FSL_DPAA_1588
    expect("PTP first", PTP_ENBL_TXTS_IOCTL, -ERANGE, PTP);
    expect("PTP last", PTP_CLEANUP_TS, -ERANGE, PTP);

    timer.valid = false;
    expect("invalid timer", PTP_ENBL_TXTS_IOCTL, -ENODEV, NONE);
    timer.valid = true;

    device.priv.tsu = NULL;
    expect("missing timer", PTP_ENBL_TXTS_IOCTL, -ENODEV, NONE);
    device.priv.tsu = &timer;
#else
    expect("PTP disabled", PTP_ENBL_TXTS_IOCTL, -EINVAL, NONE);
#endif

    device.running = false;
    expect("timestamp while down", SIOCSHWTSTAMP, -EINVAL, NONE);
    expect("PTP while down", PTP_ENBL_TXTS_IOCTL, -EINVAL, NONE);

    if (failures) {
        printf("DPAA MII ioctl: %d failures\n", failures);
        return 1;
    }

    puts("DPAA MII ioctl: PASS");
    return 0;
}
