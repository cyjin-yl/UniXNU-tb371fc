/* SPDX-License-Identifier: MIT
 * The machine's UUID (IOPlatformUUID, gethostuuid) for a RAM root.
 *
 * XNU makes it from the chip number of an Apple device. We have none, and we do
 * not invent one: this is a UUID of our own (version 8, "custom"), made from the
 * UUID of the root volume that the owner signed. Without any, gethostuuid waits
 * for ten seconds and more, and opendirectoryd with all its clients behind it.
 */
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
extern "C" {
#include <libkern/crypto/sha2.h>
#include <uuid/uuid.h>
#include "ram_root.h"
}

void
route_a_publish_machine_uuid(const uint8_t *volume_uuid)
{
	static const char label[] = "org.unixnu.machine-uuid";
	uint8_t digest[SHA256_DIGEST_LENGTH];
	uuid_string_t text;
	SHA256_CTX context;

	IOPlatformExpert *platform = IOService::getPlatform();
	IOService *provider = platform ? platform->getProvider() : NULL;
	if (provider == NULL || provider->getProperty(kIOPlatformUUIDKey) != NULL) {
		return;
	}
	SHA256_Init(&context);
	SHA256_Update(&context, label, sizeof(label));
	SHA256_Update(&context, volume_uuid, sizeof(uuid_t));
	SHA256_Final(digest, &context);
	digest[6] = (digest[6] & 0x0f) | 0x80;
	digest[8] = (digest[8] & 0x3f) | 0x80;
	uuid_unparse_upper(digest, text);
	OSString *string = OSString::withCString(text);
	if (string != NULL) {
		provider->setProperty(kIOPlatformUUIDKey, string);
		IOService::publishResource(kIOPlatformUUIDKey, string);
		string->release();
	}
}
