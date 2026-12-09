/* The offline port driver's table of enabled ports, compiled from
 * offline_port.c's lookup and its recording at probe (offline_port_info.inc).
 *
 * Both index the table by the "dpa-fman<f>-oh@<p>" device name: cdx looks a
 * port up by a name it builds, and probe records under the platform device's
 * name. A name whose indices are past the table, or a port numbered 0, must
 * be refused rather than read or written outside it.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define EINVAL 22
#define ENOENT 2
#define MAX_FMANS 1
#define MAX_OFFLINE_PORTS 4
#define EXPORT_SYMBOL(sym)
#define pr_err(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define pr_debug(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_err(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))

typedef uint32_t u32;

struct fman_offline_port_info {
	char port_name[32];
	uint32_t channel_id;
	uint32_t err_fqid;
	uint32_t default_fqid;
};
struct dpa_oh_config_s { u32 error_fqid, default_fqid; };
struct device { const char *name; };

static const char *dev_name(const struct device *dev) { return dev->name; }
static size_t strscpy(char *dst, const char *src, size_t size)
{
	size_t len = strnlen(src, size - 1);

	memcpy(dst, src, len);
	dst[len] = 0;
	return len;
}

#include "offline_port_info.inc"

static int lookup(const char *name, struct fman_offline_port_info *out)
{
	memset(out, 0, sizeof(*out));
	strncpy(out->port_name, name, sizeof(out->port_name) - 1);
	return oh_port_driver_get_port_info(out);
}

int main(void)
{
	static const struct dpa_oh_config_s config = { .error_fqid = 0x40, .default_fqid = 0x41 };
	struct device ok = { "soc:fsl,dpaa:dpa-fman0-oh@2" };
	struct device past_fman = { "soc:fsl,dpaa:dpa-fman1-oh@1" };
	struct device port_zero = { "soc:fsl,dpaa:dpa-fman0-oh@0" };
	struct device past_port = { "soc:fsl,dpaa:dpa-fman0-oh@5" };
	struct fman_offline_port_info info;
	static const struct fman_offline_port_info empty[MAX_FMANS][MAX_OFFLINE_PORTS];

	/* Recording a name outside the table writes nothing. */
	oh_port_register_info(&past_fman, 7, &config);
	oh_port_register_info(&port_zero, 7, &config);
	oh_port_register_info(&past_port, 7, &config);
	assert(!memcmp(offline_port_info, empty, sizeof(empty)));

	oh_port_register_info(&ok, 7, &config);
	assert(lookup("dpa-fman0-oh@2", &info) == 0);
	assert(info.channel_id == 7 && info.err_fqid == 0x40 && info.default_fqid == 0x41);
	assert(lookup("dpa-fman0-oh@3", &info) == -ENOENT);

	/* Looking a name up outside the table reads nothing. */
	assert(lookup("dpa-fman1-oh@1", &info) == -EINVAL);
	assert(lookup("dpa-fman9-oh@1", &info) == -EINVAL);
	assert(lookup("dpa-fman0-oh@0", &info) == -EINVAL);
	assert(lookup("dpa-fman0-oh@5", &info) == -EINVAL);
	assert(lookup("eth0", &info) == -EINVAL);
	puts("offline port table");
	return 0;
}
