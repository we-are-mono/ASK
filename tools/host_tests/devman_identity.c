/* A port record stands for its device, whatever the device is called now.
 *
 * Records are made under the names the ports had when cdx started, and a
 * device can be renamed while it is up: eth3 and eth4 swapped, or a port moved
 * into another namespace and some other device given its name. The lookups
 * compiled here from devman.c have to find a port by what it is, so a rename
 * neither moves an address onto another port nor hides it from its own.
 * Devices, their addresses and the namespaces they are in are stubs.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
#define SUCCESS 0
#define FAILURE -1
#define IF_TYPE_ETHERNET (1 << 0)
#define IF_TYPE_WLAN (1 << 5)
#define IF_TYPE_PHYSICAL (1 << 7)
enum { PROTO_IPV4 = 0, PROTO_IPV6 };
#define printk(...) ((void)snprintf(NULL, 0, __VA_ARGS__))

#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
struct list_head { struct list_head *next, *prev; };
#define list_entry(p, t, m) container_of(p, t, m)
#define list_for_each_entry(pos, head, m) \
	for (pos = list_entry((head)->next, __typeof__(*pos), m); &pos->m != (head); \
	     pos = list_entry(pos->m.next, __typeof__(*pos), m))
static void list_add_tail(struct list_head *e, struct list_head *h)
{ e->next = h; e->prev = h->prev; h->prev->next = e; h->prev = e; }

/* Locks say whether they are held, so a lookup is seen to take and drop each. */
typedef int spinlock_t;
static spinlock_t dpa_devlist_lock;
static void spin_lock(spinlock_t *l) { assert(!*l); *l = 1; }
static void spin_unlock(spinlock_t *l) { assert(*l); *l = 0; }
static int rcu_depth;
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }

/* Addresses, as the stack keeps them on a device: both families' lists are
 * RCU lists, walked here only inside a read-side section. */
struct in_ifaddr { u32 ifa_local; struct in_ifaddr *ifa_next; };
struct in_device { struct in_ifaddr *ifa_list; };
struct in6_addr { u8 s6_addr[16]; };
struct inet6_ifaddr { struct in6_addr addr; struct list_head if_list; };
struct inet6_dev { struct list_head addr_list; };
#define in_dev_for_each_ifa_rcu(ifa, in_dev) \
	for (assert(rcu_depth > 0), ifa = (in_dev)->ifa_list; ifa; ifa = ifa->ifa_next)
#define list_for_each_entry_rcu(pos, head, m) \
	for (assert(rcu_depth > 0), pos = list_entry((head)->next, __typeof__(*pos), m); \
	     &pos->m != (head); pos = list_entry(pos->m.next, __typeof__(*pos), m))

struct net { int unused; };
static struct net init_net, other_net;
static inline bool net_eq(const struct net *a, const struct net *b) { return a == b; }
struct net_device {
	char name[16];
	int ifindex;
	struct net *net;
	struct in_device *ip_ptr;
	struct inet6_dev *ip6_ptr;
	int refs;
};
static inline struct net *dev_net(const struct net_device *dev) { return dev->net; }
static inline struct in_device *__in_dev_get_rcu(const struct net_device *dev)
{
	assert(rcu_depth > 0);
	return dev->ip_ptr;
}
static inline struct inet6_dev *__in6_dev_get(const struct net_device *dev)
{
	assert(rcu_depth > 0);
	return dev->ip6_ptr;
}

/* Every device there is: two DPAA ports, a Wi-Fi VAP, and a device that is
 * no port of cdx's. */
static struct net_device port3 = { "eth3", 3, &init_net, NULL, NULL, 0 };
static struct net_device port4 = { "eth4", 4, &init_net, NULL, NULL, 0 };
static struct net_device vap = { "wlan0", 9, &init_net, NULL, NULL, 0 };
static struct net_device plain = { "dummy0", 12, &init_net, NULL, NULL, 0 };
static struct net_device *const devices[] = { &port3, &port4, &vap, &plain };

static inline void dev_hold(struct net_device *dev) { dev->refs++; }
static inline void dev_put(struct net_device *dev) { assert(dev->refs > 0); dev->refs--; }
/* As the kernel finds a device: in one namespace, by what it is called now. */
static inline struct net_device *dev_get_by_name(struct net *net, const char *name)
{
	for (size_t i = 0; i < sizeof(devices) / sizeof(devices[0]); i++)
		if (devices[i]->net == net && !strcmp(devices[i]->name, name)) {
			dev_hold(devices[i]);
			return devices[i];
		}
	return NULL;
}
static inline struct net_device *dev_get_by_index_rcu(struct net *net, int ifindex)
{
	assert(rcu_depth > 0);
	for (size_t i = 0; i < sizeof(devices) / sizeof(devices[0]); i++)
		if (devices[i]->net == net && devices[i]->ifindex == ifindex)
			return devices[i];
	return NULL;
}

/* The records, as cdx made them when it started. */
struct eth_iface_info { struct net_device *net_dev; };
struct wlan_iface_info { struct net_device *net_dev; };
struct dpa_iface_info {
	struct dpa_iface_info *next;
	uint32_t if_flags;
	uint32_t itf_id;
	uint32_t osid;
	char name[16];
	union {
		struct eth_iface_info eth_info;
		struct wlan_iface_info wlan_info;
	};
};
static struct dpa_iface_info rec_vap = { NULL, IF_TYPE_WLAN, 9, 9, "wlan0",
					 { .wlan_info = { &vap } } };
static struct dpa_iface_info rec4 = { &rec_vap, IF_TYPE_ETHERNET | IF_TYPE_PHYSICAL, 4, 4,
				      "eth4", { .eth_info = { &port4 } } };
static struct dpa_iface_info rec3 = { &rec4, IF_TYPE_ETHERNET | IF_TYPE_PHYSICAL, 3, 3,
				      "eth3", { .eth_info = { &port3 } } };
static struct dpa_iface_info *dpa_interface_info = &rec3;

/* The port a record's frames leave by, told apart per record. */
static int dpa_get_tx_fqid_devinfo_by_iface(struct dpa_iface_info *iface_info, uint32_t *fqid,
					    uint8_t *is_dscp_fq_map, uint32_t *portid,
					    uint32_t hash)
{
	(void)is_dscp_fq_map; (void)hash;
	if (fqid)
		*fqid = 0x1000 + iface_info->itf_id;
	if (portid)
		*portid = 0x100 + iface_info->itf_id;
	return SUCCESS;
}

#include "devman_identity.inc"

/* Addresses: one on eth3's port, in each family; one on the VAP; one on the
 * device that is no port. */
static struct in_ifaddr a3 = { 0x0a00003e, NULL }, avap = { 0x0a00004d, NULL };
static struct in_ifaddr aplain = { 0x0a000063, NULL };
static struct in_device in3 = { &a3 }, invap = { &avap }, inplain = { &aplain };
static struct inet6_ifaddr b3 = { .addr = { { 0xfd, [15] = 0x3e } } };
static struct inet6_dev in6_3;

static bool refs_balanced(void)
{
	for (size_t i = 0; i < sizeof(devices) / sizeof(devices[0]); i++)
		if (devices[i]->refs)
			return false;
	return !dpa_devlist_lock && !rcu_depth;
}

/* Which record an address is found on, by its interface id, and the port it
 * answers with; -1 for none. */
static int found_v4(u32 addr, uint32_t *portid)
{
	uint32_t itf = ~0u;
	int rc = dpa_get_iface_info_by_ipaddress(PROTO_IPV4, &addr, NULL, &itf, portid, 0);

	assert(refs_balanced());
	return rc == SUCCESS ? (int)itf : -1;
}

static int found_v6(const struct in6_addr *addr)
{
	uint32_t a[4], itf = ~0u;
	int rc;

	memcpy(a, addr, sizeof(a));
	rc = dpa_get_iface_info_by_ipaddress(PROTO_IPV6, a, NULL, &itf, NULL, 0);
	assert(refs_balanced());
	return rc == SUCCESS ? (int)itf : -1;
}

int main(void)
{
	uint32_t portid = 0;

	port3.ip_ptr = &in3;
	vap.ip_ptr = &invap;
	plain.ip_ptr = &inplain;
	in6_3.addr_list.next = in6_3.addr_list.prev = &in6_3.addr_list;
	list_add_tail(&b3.if_list, &in6_3.addr_list);
	port3.ip6_ptr = &in6_3;

	/* As the ports came up: each address on its own record. */
	assert(found_v4(0x0a00003e, &portid) == 3 && portid == 0x103);
	assert(found_v6(&b3.addr) == 3);
	assert(found_v4(0x0a00004d, NULL) == 9);
	/* An address on a device that is no port is on no record. */
	assert(found_v4(0x0a000063, NULL) == -1);

	/* eth3 and eth4 swapped while up: the address is still eth3's port's,
	 * and the port answered is its own. */
	strcpy(port3.name, "eth4");
	strcpy(port4.name, "eth3");
	assert(found_v4(0x0a00003e, &portid) == 3 && portid == 0x103);
	assert(found_v6(&b3.addr) == 3);

	/* The port renamed away and another device given its boot name: the
	 * port's address is still found on it, and the other device's is on
	 * no port at all. */
	strcpy(port3.name, "lan0");
	strcpy(port4.name, "eth4");
	strcpy(plain.name, "eth3");
	assert(found_v4(0x0a00003e, NULL) == 3);
	assert(found_v4(0x0a000063, NULL) == -1);

	/* A VAP renamed is the same VAP. */
	strcpy(vap.name, "wlan1");
	assert(found_v4(0x0a00004d, NULL) == 9);

	/* A port moved into another namespace takes its addresses with it:
	 * none of them is init_net's to find. */
	port3.net = &other_net;
	strcpy(port3.name, "eth3");
	strcpy(plain.name, "dummy0");
	assert(found_v4(0x0a00003e, NULL) == -1);
	assert(found_v6(&b3.addr) == -1);
	port3.net = &init_net;
	assert(found_v4(0x0a00003e, NULL) == 3);

	/* A port's record by its device, the one a tc filter on the device
	 * programs (cdx_qos.c): its own, renamed or not, and none for a VAP or
	 * a device that is no port. */
	strcpy(port3.name, "eth4");
	strcpy(port4.name, "eth3");
	assert(dpa_get_eth_iface_by_netdev(&port3) == &rec3);
	assert(dpa_get_eth_iface_by_netdev(&port4) == &rec4);
	assert(!dpa_get_eth_iface_by_netdev(&vap) && !dpa_get_eth_iface_by_netdev(&plain));
	assert(refs_balanced());

	printf("devman identity: passed\n");
	return 0;
}
