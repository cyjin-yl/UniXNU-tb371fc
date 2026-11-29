/* Independent ABI caller: never include the implementation's interface type. */
#include <assert.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void image4_v2_interface_register(const void *);
uint32_t image4_v2_set_nonce_digest(uint32_t, const void *, size_t);
uint32_t image4_v2_roll_nonce(uint32_t);
uint32_t image4_v2_load_diavlo_root_ca(const void *, size_t, const void *, size_t);
uint32_t image4_v2_load_local_policy(const void *, size_t);

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); \
} } while (0)

static _Alignas(8) unsigned char provider[0x30];
static bool protected_context;
static unsigned nonce_calls, roll_calls, root_calls, policy_calls;
static uint32_t observed_nonce, returned_status;
static const void *observed_first, *observed_second;
static size_t observed_first_size, observed_second_size;
static bool expected_panic;
static jmp_buf panic_target;

bool
pmap_in_ppl(void)
{
	return protected_context;
}

void
panic(const char *message, ...)
{
	CHECK(expected_panic);
	CHECK(strcmp(message, "libImage4_V2 interface already set") == 0);
	longjmp(panic_target, 1);
}

static void
set_nonce(uint32_t nonce, const void *digest, size_t length)
{
	CHECK(protected_context);
	++nonce_calls;
	observed_nonce = nonce;
	observed_first = digest;
	observed_first_size = length;
}

static void
roll_nonce(uint32_t nonce)
{
	CHECK(protected_context);
	++roll_calls;
	observed_nonce = nonce;
}

static uint32_t
load_root(const void *first, size_t first_size, const void *second,
    size_t second_size)
{
	++root_calls;
	observed_first = first;
	observed_second = second;
	observed_first_size = first_size;
	observed_second_size = second_size;
	return returned_status;
}

static uint32_t
load_policy(const void *first, size_t first_size)
{
	++policy_calls;
	observed_first = first;
	observed_first_size = first_size;
	return returned_status;
}

static void
forbidden_slot(void)
{
	fputs("unreviewed initializer/evaluator called\n", stderr);
	exit(1);
}

static void
prepare_provider(bool callbacks)
{
	void (*reserved)(void) = forbidden_slot;
	memcpy(provider + 0x00, &reserved, sizeof(reserved));
	memcpy(provider + 0x28, &reserved, sizeof(reserved));
	if (callbacks) {
		void (*set)(uint32_t, const void *, size_t) = set_nonce;
		void (*roll)(uint32_t) = roll_nonce;
		uint32_t (*root)(const void *, size_t, const void *, size_t) = load_root;
		uint32_t (*policy)(const void *, size_t) = load_policy;
		memcpy(provider + 0x08, &set, sizeof(set));
		memcpy(provider + 0x10, &roll, sizeof(roll));
		memcpy(provider + 0x18, &root, sizeof(root));
		memcpy(provider + 0x20, &policy, sizeof(policy));
	}
	image4_v2_interface_register(provider);
}

int
main(int argc, char **argv)
{
	static const unsigned char manifest[] = {0x30, 0x03, 0x01, 0x02, 0x03};
	static const unsigned char payload[] = {0xde, 0xad, 0xbe, 0xef};
	static const uint32_t statuses[] = {0, 3, 8, 9, 10, 11, 28, 65535};
	const size_t wide_first = ((size_t)1 << 35) + 0x1234;
	const size_t wide_second = ((size_t)1 << 36) + 0x5678;
	CHECK(argc == 2);
	CHECK(sizeof(void *) == 8);
	CHECK(sizeof(provider) == 0x30);

	if (strcmp(argv[1], "unregistered") == 0) {
		CHECK(image4_v2_load_diavlo_root_ca(manifest, sizeof(manifest),
		    payload, sizeof(payload)) == 8);
		CHECK(image4_v2_load_local_policy(manifest, sizeof(manifest)) == 8);
		CHECK(image4_v2_set_nonce_digest(1, payload, sizeof(payload)) == 8);
		CHECK(image4_v2_roll_nonce(1) == 8);
	} else if (strcmp(argv[1], "absent-callbacks") == 0) {
		prepare_provider(false);
		protected_context = true;
		CHECK(image4_v2_load_diavlo_root_ca(manifest, sizeof(manifest),
		    payload, sizeof(payload)) == 8);
		CHECK(image4_v2_load_local_policy(manifest, sizeof(manifest)) == 8);
		CHECK(image4_v2_set_nonce_digest(1, payload, sizeof(payload)) == 8);
		CHECK(image4_v2_roll_nonce(1) == 8);
	} else if (strcmp(argv[1], "ordinary-context") == 0) {
		prepare_provider(true);
		CHECK(!protected_context);
		CHECK(image4_v2_set_nonce_digest(16, payload, sizeof(payload)) == 8);
		CHECK(image4_v2_roll_nonce(16) == 8);
		CHECK(nonce_calls == 0 && roll_calls == 0);
	} else if (strcmp(argv[1], "protected-dispatch") == 0) {
		prepare_provider(true);
		protected_context = true;
		CHECK(image4_v2_set_nonce_digest(16, payload, sizeof(payload)) == 0);
		CHECK(nonce_calls == 1 && observed_nonce == 16);
		CHECK(observed_first == payload && observed_first_size == sizeof(payload));
		CHECK(image4_v2_roll_nonce(7) == 0);
		CHECK(roll_calls == 1 && observed_nonce == 7);
		protected_context = false;
		CHECK(image4_v2_set_nonce_digest(8, payload, sizeof(payload)) == 8);
		CHECK(image4_v2_roll_nonce(8) == 8);
		CHECK(nonce_calls == 1 && roll_calls == 1);
	} else if (strcmp(argv[1], "invalid-input") == 0) {
		prepare_provider(true);
		CHECK(image4_v2_load_diavlo_root_ca(NULL, 1, payload, 1) == 3);
		CHECK(image4_v2_load_diavlo_root_ca(manifest, 0, payload, 1) == 3);
		CHECK(image4_v2_load_diavlo_root_ca(manifest, 1, NULL, 1) == 3);
		CHECK(image4_v2_load_diavlo_root_ca(manifest, 1, payload, 0) == 3);
		CHECK(image4_v2_load_local_policy(NULL, 1) == 3);
		CHECK(image4_v2_load_local_policy(manifest, 0) == 3);
		CHECK(root_calls == 0 && policy_calls == 0);
	} else if (strcmp(argv[1], "invalid-before-registration") == 0) {
		CHECK(image4_v2_load_diavlo_root_ca(NULL, 1, payload, 1) == 3);
		CHECK(image4_v2_load_local_policy(NULL, 1) == 3);
	} else if (strcmp(argv[1], "arguments-and-status") == 0) {
		prepare_provider(true);
		for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); ++i) {
			returned_status = statuses[i];
			CHECK(image4_v2_load_diavlo_root_ca(manifest, wide_first,
			    payload, wide_second) == statuses[i]);
			CHECK(observed_first == manifest && observed_second == payload);
			CHECK(observed_first_size == wide_first && observed_second_size == wide_second);
			CHECK(root_calls == i + 1);
			CHECK(image4_v2_load_local_policy(manifest, wide_first) == statuses[i]);
			CHECK(observed_first == manifest && observed_first_size == wide_first);
			CHECK(policy_calls == i + 1);
		}
		CHECK(nonce_calls == 0 && roll_calls == 0);
		CHECK(manifest[0] == 0x30 && payload[0] == 0xde);
	} else if (strcmp(argv[1], "duplicate-registration") == 0) {
		prepare_provider(true);
		expected_panic = true;
		if (setjmp(panic_target) == 0) {
			image4_v2_interface_register(provider);
			CHECK(false);
		}
	} else {
		CHECK(false);
	}
	puts("passed");
	return 0;
}
