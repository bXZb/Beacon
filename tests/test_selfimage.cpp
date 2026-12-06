/* selfimage.h 的可执行规格：本构建架构的映像头，不靠 MZ / PE 签名来认。
 *
 * profile 可以换掉这两个签名（.stage.magic_mz_x64 / magic_pe），我方加载器也
 * 不看它们——所以凡是自己走自己映像头的地方都不能以“是不是 MZ”开头：2026-12-06
 * 之前 register_exception_tables、睡眠掩码的节表、beacon_info_fill、binfo 的节表
 * 都这么开头，magic_mz 不是 M 开头时 beacon 没登记展开表、睡眠什么都不遮，
 * 而且没有任何报错（raw-first 第 3 步，_re/stageopts_live.py）。
 */
#include "test_harness.h"
#include <string.h>
#include "../src/selfimage.h"

#if defined(_M_X64)
#define SELF_MAGIC  IMAGE_NT_OPTIONAL_HDR64_MAGIC
#define OTHER_MAGIC IMAGE_NT_OPTIONAL_HDR32_MAGIC
#else
#define SELF_MAGIC  IMAGE_NT_OPTIONAL_HDR32_MAGIC
#define OTHER_MAGIC IMAGE_NT_OPTIONAL_HDR64_MAGIC
#endif

/* 一张只有头的映像：一页 0x1000，NT 头在 at，两节。两个签名由调用者给。
 * 返回放好的 NT 头。 */
static IMAGE_NT_HEADERS * build_image(unsigned char * img, unsigned long at, const char * mz, const char * pesig, unsigned short opt_magic) {
	IMAGE_NT_HEADERS * nth = (IMAGE_NT_HEADERS *)(img + at);
	memset(img, 0, 0x1000);
	memcpy(img, mz, 4);
	*(unsigned long *)(img + 0x3C) = at;
	memcpy(img + at, pesig, 4);
	nth->FileHeader.Machine = 0x8664;
	nth->FileHeader.NumberOfSections = 2;
	nth->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
	nth->OptionalHeader.Magic = opt_magic;
	nth->OptionalHeader.SizeOfImage = 0xC2000;
	return nth;
}

TEST(selfimage_finds_the_headers_whatever_the_two_magics_are) {
	static unsigned char img[0x1000];
	IMAGE_NT_HEADERS * nth;

	nth = build_image(img, 0x80, "MZAR", "PE\0\0", SELF_MAGIC);      /* what default.profile ships with */
	CHECK(self_nt_headers(img) == nth);
	CHECK(nth == (IMAGE_NT_HEADERS *)(img + 0x80));
	CHECK(nth->OptionalHeader.SizeOfImage == 0xC2000);
	CHECK(nth->FileHeader.NumberOfSections == 2);

	/* .stage.magic_mz_x64 "ARLM" / .stage.magic_pe "NOPE": neither starts with MZ or PE */
	nth = build_image(img, 0x80, "ARLM", "NOPE", SELF_MAGIC);
	CHECK(self_nt_headers(img) == nth);

	/* the stock pair */
	nth = build_image(img, 0x80, "MZ\0\0", "PE\0\0", SELF_MAGIC);
	CHECK(self_nt_headers(img) == nth);
}

TEST(selfimage_refuses_what_is_not_an_image_of_this_build) {
	static unsigned char img[0x1000];
	unsigned long last = 0x1000 - sizeof(IMAGE_NT_HEADERS);   /* in x64's C it is not a constant expression */
	IMAGE_NT_HEADERS * nth;

	nth = build_image(img, 0x80, "MZAR", "PE\0\0", OTHER_MAGIC);     /* the other architecture's optional header */
	CHECK(self_nt_headers(img) == NULL);

	nth = build_image(img, 0x80, "MZAR", "PE\0\0", SELF_MAGIC);
	nth->FileHeader.SizeOfOptionalHeader = 0xE0;
	CHECK(self_nt_headers(img) == NULL);

	nth = build_image(img, 0x80, "MZAR", "PE\0\0", SELF_MAGIC);
	nth->FileHeader.NumberOfSections = 0;
	CHECK(self_nt_headers(img) == NULL);
	nth->FileHeader.NumberOfSections = 97;
	CHECK(self_nt_headers(img) == NULL);

	/* e_lfanew: the read of the NT headers has to stay inside the first page */
	nth = build_image(img, 0x80, "MZAR", "PE\0\0", SELF_MAGIC);
	*(unsigned long *)(img + 0x3C) = 0x20;
	CHECK(self_nt_headers(img) == NULL);
	nth = build_image(img, 0x3F0, "MZAR", "PE\0\0", SELF_MAGIC);     /* past 0x400: a long .stage.rich_header gets it there */
	CHECK(self_nt_headers(img) == nth);
	nth = build_image(img, last, "MZAR", "PE\0\0", SELF_MAGIC);      /* the last one that fits */
	CHECK(self_nt_headers(img) == nth);
	nth = build_image(img, last - 1, "MZAR", "PE\0\0", SELF_MAGIC);
	*(unsigned long *)(img + 0x3C) = last + 1;                       /* one past it */
	CHECK(self_nt_headers(img) == NULL);

	CHECK(self_nt_headers(NULL) == NULL);
}
