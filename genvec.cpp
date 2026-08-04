#include "monocypher.h"
#include <cstdio>
#include <cstring>
#include <cstdint>

static void hex(const char *label, const uint8_t *d, size_t n)
{
	printf("%s ", label);
	for (size_t i = 0; i < n; i++) printf("%02x", d[i]);
	printf("\n");
}

int main()
{
	/* Deterministic inputs. */
	uint8_t key[32], nonce24[24], msg[80];
	for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7 + 1);
	for (int i = 0; i < 24; i++) nonce24[i] = (uint8_t)(i * 3 + 5);
	for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 11 + 3);

	/* HChaCha20 */
	uint8_t hout[32];
	crypto_chacha20_h(hout, key, nonce24);
	hex("hchacha20", hout, 32);

	/* ChaCha20 djb: 8-byte nonce, 64-bit counter */
	uint8_t stream[64];
	memset(stream, 0, sizeof(stream));
	crypto_chacha20_djb(stream, nullptr, 64, key, nonce24 + 16, 0);
	hex("chacha20_djb_ctr0", stream, 64);
	crypto_chacha20_djb(stream, nullptr, 64, key, nonce24 + 16, 1);
	hex("chacha20_djb_ctr1", stream, 64);

	/* Poly1305 */
	uint8_t mac[16];
	crypto_poly1305(mac, msg, sizeof(msg), key);
	hex("poly1305", mac, 16);

	/* BLAKE2b-512 over a 96-byte input */
	uint8_t bin[96], bout[64];
	for (size_t i = 0; i < sizeof(bin); i++) bin[i] = (uint8_t)(i * 5 + 9);
	crypto_blake2b(bout, 64, bin, sizeof(bin));
	hex("blake2b64", bout, 64);

	/* X25519 */
	uint8_t sec[32], pub[32], peer_sec[32], peer_pub[32], shared[32];
	for (int i = 0; i < 32; i++) sec[i] = (uint8_t)(i + 20);
	for (int i = 0; i < 32; i++) peer_sec[i] = (uint8_t)(i + 90);
	crypto_x25519_public_key(pub, sec);
	crypto_x25519_public_key(peer_pub, peer_sec);
	crypto_x25519(shared, sec, peer_pub);
	hex("x25519_sec", sec, 32);
	hex("x25519_pub", pub, 32);
	hex("x25519_peer_pub", peer_pub, 32);
	hex("x25519_shared", shared, 32);

	/* Incremental AEAD as OpenTTD uses it: empty AD, three successive records
	 * to exercise the rekey ratchet. */
	crypto_aead_ctx ctx;
	crypto_aead_init_x(&ctx, key, nonce24);
	for (int rec = 0; rec < 3; rec++) {
		size_t len = 10 + rec * 17;
		uint8_t buf[80], m[16];
		memcpy(buf, msg, len);
		crypto_aead_write(&ctx, buf, m, nullptr, 0, buf, len);
		char lbl[64];
		snprintf(lbl, sizeof(lbl), "aead_rec%d_len%zu_mac", rec, len);
		hex(lbl, m, 16);
		snprintf(lbl, sizeof(lbl), "aead_rec%d_ct", rec);
		hex(lbl, buf, len);
	}

	return 0;
}
