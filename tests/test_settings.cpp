/* settings blob 的可执行规格 —— TeamServer patch 进 beacon 的配置格式：
 *   [u16 index][u16 type][u16 length][payload]...，index=0 终止。
 * 掩码（raw-first 第 2 步，2026-12-06）：块尾 8 字节是每个载荷自己的种子，
 * 之前的每一字节与“从种子按字节步进的密钥流”异或（settings.cpp 的
 * settings_unstream）。整包 XOR 0x2E 已不用。参考实现：_re/cfg_stream.py，
 * TS 侧：beacon/ConfigBlock.java。
 * type: 1=u16(网络序) 2=u32(网络序) 3=定长字节串
 */
#include "test_harness.h"
#include <Windows.h>
#include <stdlib.h>
#include <string.h>
#include "../src/lit.h"   /* XLIT_MUL / XLIT_ADD：密钥流的步进 */
#include "beacon.h"   /* setting_short/int/ptr 声明 */

/* settings.cpp 中的全局补丁区（外部链接，测试直接注入） */
extern char myargs[];

#define BLOB_SIZE 6144     /* settings.cpp: SETTINGS_BLOB_SIZE */
#define SEED_SIZE 8

static void put_u16(unsigned char * p, unsigned int v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)(v & 0xff); }
static void put_u32(unsigned char * p, unsigned long v) {
	p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)(v & 0xff);
}

/* setting[1] = TYPE_SHORT 0x0102, [2] = TYPE_INT 0xAABBCCDD, [3] = TYPE_PTR
   "test-string\0"（长度含结尾 NUL——settings_init 按 length 原样拷贝不做补零，
   TS patch 语义同样要求串自带 NUL），index=0 终止（已零填充）。与
   cfg_stream.py 的 tlv_of_test_vector() 是同一张表。 */
static void build_tlv(unsigned char * blob) {
	unsigned char * p = blob;
	memset(blob, 0, BLOB_SIZE);
	put_u16(p, 1); put_u16(p + 2, 1); put_u16(p + 4, 2); put_u16(p + 6, 0x0102); p += 8;
	put_u16(p, 2); put_u16(p + 2, 2); put_u16(p + 4, 4); put_u32(p + 6, 0xAABBCCDD); p += 10;
	put_u16(p, 3); put_u16(p + 2, 3); put_u16(p + 4, 12);
	memcpy(p + 6, "test-string", 12);
}

/* TS 侧 ConfigBlock 的做法：尾部的种子留在明文，之前的每一字节异或密钥流 */
static void obfuscate(unsigned char * blob, unsigned long long seed) {
	int i;
	unsigned long long h = seed;
	for (i = 0; i < BLOB_SIZE - SEED_SIZE; i++) {
		h = h * XLIT_MUL + XLIT_ADD;
		blob[i] = (unsigned char)(blob[i] ^ (unsigned char)(h >> 56));
	}
	memcpy(blob + BLOB_SIZE - SEED_SIZE, &seed, SEED_SIZE);
}

static int nib(char c) {
	return c <= '9' ? c - '0' : (c | 32) - 'a' + 10;
}

static void unhex(const char * hex, unsigned char * out, int n) {
	int i;
	for (i = 0; i < n; i++)
		out[i] = (unsigned char)((nib(hex[i * 2]) << 4) | nib(hex[i * 2 + 1]));
}

TEST(settings_parse_all_types) {
	unsigned char * blob = (unsigned char *)malloc(BLOB_SIZE);
	build_tlv(blob);
	obfuscate(blob, 0xFEDCBA9876543210ULL);
	memcpy(myargs, blob, BLOB_SIZE);

	settings_init(NULL);

	CHECK(setting_short(1) == 0x0102);
	CHECK(setting_int(2) == 0xAABBCCDDu);
	CHECK(setting_ptr(3) != NULL && strcmp(setting_ptr(3), "test-string") == 0);

	/* 未设置项：short/int 返回 0，ptr 返回 NULL */
	CHECK(setting_short(77) == 0);
	CHECK(setting_int(77) == 0);
	CHECK(setting_ptr(77) == NULL);

	/* 类型不匹配：返回零值而非越界解释 */
	CHECK(setting_int(1) == 0);
	CHECK(setting_short(2) == 0);
	CHECK(setting_ptr(1) == NULL);
	free(blob);
}

TEST(settings_empty_blob_parses_to_zero) {
	unsigned char * blob = (unsigned char *)calloc(1, BLOB_SIZE);
	obfuscate(blob, 1ULL);
	memcpy(myargs, blob, BLOB_SIZE);
	settings_init(NULL);
	CHECK(setting_short(1) == 0);
	CHECK(setting_ptr(1) == NULL);
	free(blob);
}

/* 密钥流是 TS 侧 ConfigBlock 和这里共同实现的东西：两头各自照着同一个
 * 参考写，这个向量是参考（_re/cfg_stream.py vector）给的——种子
 * 0x0123456789ABCDEF、同一张表、其余零填充。beacon/ConfigBlockTest 在
 * TS 那边核对它编码出来也是这些字节。 */
TEST(settings_block_decodes_the_reference_vector) {
	unsigned char * blob = (unsigned char *)calloc(1, BLOB_SIZE);
	unhex("2ccb86e3c606f6da0c0fe3ba763cd587df86416e34258a0da4088b31640a444be43eb589c0c42b71a07e73ffeab55398", blob, 48);
	memcpy(blob + BLOB_SIZE - SEED_SIZE, "\xef\xcd\xab\x89\x67\x45\x23\x01", SEED_SIZE);
	memcpy(myargs, blob, BLOB_SIZE);

	settings_init(NULL);

	CHECK(setting_short(1) == 0x0102);
	CHECK(setting_int(2) == 0xAABBCCDDu);
	CHECK(setting_ptr(3) != NULL && strcmp(setting_ptr(3), "test-string") == 0);
	free(blob);
}

/* 整包 XOR 0x2E（2026-12-06 之前的写法）不再是能读的东西：读出来不是表。
 * 两头要一起换——旧 TS 配新 beacon、新 TS 配旧 beacon，beacon 都读不到
 * 配置（settings 为空，不上线）。 */
TEST(settings_block_is_not_the_stock_encoding_any_more) {
	unsigned char * blob = (unsigned char *)malloc(BLOB_SIZE);
	int i;
	build_tlv(blob);
	for (i = 0; i < BLOB_SIZE; i++)
		blob[i] = (unsigned char)(blob[i] ^ 0x2E);
	memcpy(myargs, blob, BLOB_SIZE);

	settings_init(NULL);

	CHECK(setting_short(1) != 0x0102);
	CHECK(setting_ptr(3) == NULL || strcmp(setting_ptr(3), "test-string") != 0);
	free(blob);
}
