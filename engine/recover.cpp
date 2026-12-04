//recover.cpp
/*
	DeepTrace 복구 엔진

	디스크 이미지 파일이나 실제 드라이브를 "읽기 전용"으로 열어서
	1) 파티션 테이블(MBR / GPT)을 해석하고
	2) FAT12/16/32, exFAT, NTFS 에서 삭제된 파일을 찾아 복구하고
	3) 파일 시스템 정보가 없어도 파일 시그니처로 파일을 찾아내는 카빙을 수행한다.

	결과는 <출력폴더>/manifest.json 과 <출력폴더>/files/ 아래에 저장된다.
	원본에는 어떤 경우에도 쓰지 않는다.

	빌드:  g++ -std=c++17 -O2 -o recover.exe recover.cpp
	       cl /std:c++17 /O2 /EHsc /utf-8 recover.cpp
*/
#define _CRT_SECURE_NO_WARNINGS
#define _FILE_OFFSET_BITS 64
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <initializer_list>
#include <string>
#include <vector>
#include <set>
#include <unordered_map>
#include <algorithm>
#include <filesystem>
#include <fstream>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <shellapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "shell32.lib")
#endif
#else
#include <fcntl.h>
#include <unistd.h>
#endif
using namespace std;
namespace fs = std::filesystem;

typedef uint8_t		u8;
typedef uint16_t	u16;
typedef uint32_t	u32;
typedef uint64_t	u64;

// ───────────────────────── 공통 도구 ─────────────────────────

static inline u16 rd16(const u8* p)		{ u16 v; memcpy(&v, p, 2); return v; }
static inline u32 rd32(const u8* p)		{ u32 v; memcpy(&v, p, 4); return v; }
static inline u64 rd64(const u8* p)		{ u64 v; memcpy(&v, p, 8); return v; }
static inline u16 be16(const u8* p)		{ return (u16)((p[0] << 8) | p[1]); }
static inline u32 be32(const u8* p)		{ return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3]; }
static inline u64 be64(const u8* p)		{ return ((u64)be32(p) << 32) | be32(p + 4); }

static void Progress(int pct, const string& msg)
{
	fprintf(stderr, "PROGRESS %d %s\n", pct, msg.c_str());
	fflush(stderr);
}

static void AppendUtf8(string& out, u32 cp)
{
	if (cp < 0x80)
	{
		out += (char)cp;
	}
	else if (cp < 0x800)
	{
		out += (char)(0xC0 | (cp >> 6));
		out += (char)(0x80 | (cp & 0x3F));
	}
	else if (cp < 0x10000)
	{
		out += (char)(0xE0 | (cp >> 12));
		out += (char)(0x80 | ((cp >> 6) & 0x3F));
		out += (char)(0x80 | (cp & 0x3F));
	}
	else
	{
		out += (char)(0xF0 | (cp >> 18));
		out += (char)(0x80 | ((cp >> 12) & 0x3F));
		out += (char)(0x80 | ((cp >> 6) & 0x3F));
		out += (char)(0x80 | (cp & 0x3F));
	}
}

// UTF-16 → UTF-8 (짝이 맞지 않는 서로게이트는 '?' 로 바꾼다)
static string Utf16ToUtf8(const u16* s, size_t n)
{
	string out;
	for (size_t i = 0; i < n; i++)
	{
		u32 c = s[i];
		if (c >= 0xD800 && c <= 0xDBFF)
		{
			if (i + 1 < n && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF)
			{
				c = 0x10000 + ((c - 0xD800) << 10) + (s[i + 1] - 0xDC00);
				i++;
			}
			else
			{
				c = '?';
			}
		}
		else if (c >= 0xDC00 && c <= 0xDFFF)
		{
			c = '?';
		}
		AppendUtf8(out, c);
	}
	return out;
}

#ifdef _WIN32
static wstring Widen(const string& s)
{
	if (s.empty()) return wstring();
	int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
	wstring w(n, L'\0');
	MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
	return w;
}

static string Narrow(const wchar_t* w)
{
	vector<u16> tmp;
	for (; *w; w++) tmp.push_back((u16)*w);
	return Utf16ToUtf8(tmp.data(), tmp.size());
}
#endif

static string JsonEscape(const string& s)
{
	string o;
	for (unsigned char c : s)
	{
		if (c == '"')			o += "\\\"";
		else if (c == '\\')		o += "\\\\";
		else if (c < 0x20)
		{
			char b[8];
			snprintf(b, sizeof(b), "\\u%04x", c);
			o += b;
		}
		else					o += (char)c;
	}
	return o;
}

// 윈도우에서 파일 이름으로 쓸 수 없는 문자를 '_' 로 바꾼다
static string SafeName(const string& name)
{
	string o;
	for (unsigned char c : name)
	{
		if (c < 0x20 || strchr("<>:\"/\\|?*", c))	o += '_';
		else										o += (char)c;
	}
	// UTF-8 글자 경계를 지키면서 150 바이트로 자른다
	if (o.size() > 150)
	{
		size_t dot = o.rfind('.');
		string ext = (dot != string::npos && o.size() - dot <= 12) ? o.substr(dot) : "";
		size_t cut = 150 - ext.size();
		while (cut > 0 && ((unsigned char)o[cut] & 0xC0) == 0x80) cut--;
		o = o.substr(0, cut) + ext;
	}
	while (!o.empty() && (o.back() == ' ' || o.back() == '.')) o.pop_back();
	if (o.empty()) o = "noname";
	return o;
}

static string DosTime(u16 date, u16 time)
{
	if (date == 0) return "";
	int y = 1980 + (date >> 9), mo = (date >> 5) & 15, d = date & 31;
	int h = time >> 11, mi = (time >> 5) & 63, s = (time & 31) * 2;
	if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return "";
	char b[32];
	snprintf(b, sizeof(b), "%04d-%02d-%02d %02d:%02d:%02d", y, mo, d, h, mi, s);
	return b;
}

// NTFS FILETIME(1601년부터 100ns 단위, UTC) → 문자열
static string FileTime(u64 ft)
{
	if (ft == 0) return "";
	long long secs = (long long)(ft / 10000000ULL) - 11644473600LL;
	long long days = secs / 86400, rem = secs % 86400;
	if (rem < 0) { rem += 86400; days--; }
	long long z = days + 719468;
	long long era = (z >= 0 ? z : z - 146096) / 146097;
	long long doe = z - era * 146097;
	long long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	long long y = yoe + era * 400;
	long long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	long long mp = (5 * doy + 2) / 153;
	long long d = doy - (153 * mp + 2) / 5 + 1;
	long long m = mp < 10 ? mp + 3 : mp - 9;
	if (m <= 2) y++;
	if (y < 1601 || y > 9999) return "";
	char b[40];
	snprintf(b, sizeof(b), "%04lld-%02lld-%02lld %02lld:%02lld:%02lldZ", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60);
	return b;
}

// ───────────────────────── 원본(이미지/드라이브) 읽기 ─────────────────────────

class Source
{
private:
#ifdef _WIN32
	HANDLE	handle;
#else
	int		fd;
#endif
	u64		total;

public:
	u64		badBytes;

public:
	Source() : total(0), badBytes(0)
	{
#ifdef _WIN32
		handle = INVALID_HANDLE_VALUE;
#else
		fd = -1;
#endif
	}
	~Source()
	{
#ifdef _WIN32
		if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
#else
		if (fd >= 0) close(fd);
#endif
	}

public:
	u64 Size() const		{ return total; }

	bool Open(const string& path)
	{
#ifdef _WIN32
		// 읽기 전용으로만 연다. 쓰기 권한은 요청하지 않는다.
		handle = CreateFileW(Widen(path).c_str(), GENERIC_READ,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
		if (handle == INVALID_HANDLE_VALUE) return false;
		LARGE_INTEGER li;
		if (GetFileSizeEx(handle, &li) && li.QuadPart > 0)
		{
			total = (u64)li.QuadPart;
		}
		else
		{
			GET_LENGTH_INFORMATION gl;
			DWORD ret = 0;
			if (DeviceIoControl(handle, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gl, sizeof(gl), &ret, NULL))
				total = (u64)gl.Length.QuadPart;
			// 볼륨 끝 부분까지 읽을 수 있게 한다(실패해도 무시)
			DeviceIoControl(handle, FSCTL_ALLOW_EXTENDED_DASD_IO, NULL, 0, NULL, 0, &ret, NULL);
		}
#else
		fd = open(path.c_str(), O_RDONLY);
		if (fd < 0) return false;
		off_t e = lseek(fd, 0, SEEK_END);
		total = e > 0 ? (u64)e : 0;
#endif
		return total > 0;
	}

	// 임의 위치 읽기. 장치는 섹터 단위로만 읽을 수 있으므로 4096 바이트 경계에 맞춰 읽는다.
	// 읽지 못한 부분(불량 섹터, 범위 밖)은 0 으로 채운다.
	bool Read(u64 off, void* dst, size_t len)
	{
		if (len == 0) return true;
		if (off >= total)
		{
			memset(dst, 0, len);
			return false;
		}
		size_t n = (size_t)min<u64>(len, total - off);
		if (n < len) memset((u8*)dst + n, 0, len - n);
		u64 a = off & ~(u64)4095;
		u64 e = (off + n + 4095) & ~(u64)4095;
		if (e > total) e = (total + 511) & ~(u64)511;
		vector<u8> tmp((size_t)(e - a), 0);
		if (!RawRead(a, tmp.data(), tmp.size()))
		{
			// 한 번에 읽기 실패 → 4096 바이트씩 다시 시도하고, 안 되는 블록은 0 으로 둔다
			for (u64 p = a; p < e; p += 4096)
			{
				size_t blk = (size_t)min<u64>(4096, e - p);
				if (!RawRead(p, tmp.data() + (p - a), blk))
				{
					memset(tmp.data() + (p - a), 0, blk);
					badBytes += blk;
				}
			}
		}
		memcpy(dst, tmp.data() + (off - a), n);
		return n == len;
	}

private:
	bool RawRead(u64 off, u8* dst, size_t len)
	{
		size_t got = 0;
#ifdef _WIN32
		LARGE_INTEGER li;
		li.QuadPart = (LONGLONG)off;
		if (!SetFilePointerEx(handle, li, NULL, FILE_BEGIN)) return false;
		while (got < len)
		{
			DWORD r = 0;
			if (!ReadFile(handle, dst + got, (DWORD)(len - got), &r, NULL)) return false;
			if (r == 0) break;
			got += r;
		}
#else
		while (got < len)
		{
			long r = (long)pread(fd, dst + got, len - got, (off_t)(off + got));
			if (r < 0) return false;
			if (r == 0) break;
			got += (size_t)r;
		}
#endif
		if (got < len) memset(dst + got, 0, len - got);
		return true;
	}
};

// 카빙 검사용 작은 캐시 리더
class Reader
{
private:
	Source&		src;
	u64			base;
	vector<u8>	buf;

public:
	Reader(Source& _src) : src(_src), base(~(u64)0) {}

public:
	u64 Size() const		{ return src.Size(); }

	bool Get(u64 off, void* dst, size_t len)
	{
		if (off > src.Size() || len > src.Size() - off) return false;
		if (len > 65536) return src.Read(off, dst, len);
		if (base == ~(u64)0 || off < base || off + len > base + buf.size())
		{
			base = off & ~(u64)4095;
			size_t n = (size_t)min<u64>(1 << 20, src.Size() - base);
			buf.resize(n);
			src.Read(base, buf.data(), n);
		}
		memcpy(dst, buf.data() + (off - base), len);
		return true;
	}
	int Byte(u64 off)
	{
		u8 b;
		return Get(off, &b, 1) ? b : -1;
	}
};

// ───────────────────────── 결과 기록 ─────────────────────────

struct Extent
{
	u64		off;		// 원본에서의 절대 위치
	u64		len;
	bool	sparse;		// true 면 0 으로 채움
};

struct Item
{
	int		id = 0;
	int		part = -1;
	string	method;		// fat / exfat / ntfs / carve
	string	name;
	string	path;
	string	status;		// good / partial / overwritten / unsupported / empty / carved
	string	note;
	string	created, modified, accessed, changed;
	u64		size = 0;
	u64		offset = 0;	// 첫 데이터의 절대 위치
	string	out;		// 출력 폴더 기준 상대 경로 (복구하지 않았으면 빈 문자열)
};

struct AllocMap
{
	u64			start = 0, end = 0;		// 볼륨 범위(절대 위치)
	u64			dataOff = 0;			// 클러스터 0번(비트 0)의 절대 위치
	u32			clusSize = 0;
	vector<u8>	bits;					// 1 = 사용 중
	u64			count = 0;

	bool Allocated(u64 off) const
	{
		if (off < dataOff) return true;		// 부트 영역, FAT 등 시스템 영역
		u64 i = (off - dataOff) / clusSize;
		if (i >= count) return false;
		return (bits[(size_t)(i >> 3)] >> (i & 7)) & 1;
	}
};

static string			g_outDir;
static bool				g_listOnly = false;
static vector<Item>		g_items;
static vector<AllocMap>	g_allocs;
static set<u64>			g_recovered;	// 파일 시스템 기록으로 이미 복구한 데이터의 시작 위치

static fs::path OutPath(const string& rel)
{
	return fs::u8path(g_outDir) / fs::u8path(rel);
}

// 항목을 등록하고, 가능하면 데이터를 파일로 내보낸다
static void Emit(Source& src, Item it, const vector<Extent>& ext, const vector<u8>* resident)
{
	it.id = (int)g_items.size() + 1;
	bool write = !g_listOnly && (it.status == "good" || it.status == "partial" || it.status == "carved");
	if (write && (resident || !ext.empty()))
	{
		char pre[32];
		snprintf(pre, sizeof(pre), "%06d_", it.id);
		string rel = "files/" + it.method + "/" + pre + SafeName(it.name);
		ofstream f(OutPath(rel), ios::binary);
		if (f)
		{
			if (resident)
			{
				f.write((const char*)resident->data(), (streamsize)resident->size());
			}
			else
			{
				vector<u8> buf(4 << 20);
				u64 left = it.size;
				for (const Extent& e : ext)
				{
					u64 el = min(e.len, left);
					for (u64 done = 0; done < el; )
					{
						size_t n = (size_t)min<u64>(buf.size(), el - done);
						if (e.sparse)	memset(buf.data(), 0, n);
						else			src.Read(e.off + done, buf.data(), n);
						f.write((const char*)buf.data(), (streamsize)n);
						done += n;
					}
					left -= el;
					if (left == 0) break;
				}
			}
			if (f.good())
			{
				it.out = rel;
				if (it.method != "carve" && it.status == "good" && it.offset) g_recovered.insert(it.offset);
			}
			else
			{
				it.note += " write-error";
			}
		}
		else
		{
			it.note += " cannot-create-output";
		}
	}
	g_items.push_back(it);
}

// ───────────────────────── FAT12 / FAT16 / FAT32 ─────────────────────────
/*
	FAT 에서 파일을 지우면 디렉터리 엔트리의 첫 바이트가 0xE5 로 바뀌고
	FAT 의 클러스터 체인이 0 으로 지워진다. 시작 클러스터와 크기는 남아 있으므로
	시작 클러스터부터 "지금 비어 있는 클러스터"를 차례로 모아 복구한다.
*/
class FatVolume
{
private:
	Source&		src;
	int			part;
	u64			base, volSize;
	u32			bps, spc, rsvd, nfats, rootEnts, fatSz, rootClus, clusCount, clusSize;
	u64			rootDirOff, dataOff;
	int			type;		// 12, 16, 32
	vector<u8>	fat;
	set<u32>	visited;

public:
	FatVolume(Source& _src, int _part, u64 _base, u64 _size) : src(_src), part(_part), base(_base), volSize(_size) {}

public:
	string TypeName() const		{ return "FAT" + to_string(type); }

	bool Load()
	{
		u8 b[512];
		src.Read(base, b, 512);
		bps = rd16(b + 11);
		spc = b[13];
		rsvd = rd16(b + 14);
		nfats = b[16];
		rootEnts = rd16(b + 17);
		u64 totSec = rd16(b + 19) ? rd16(b + 19) : rd32(b + 32);
		fatSz = rd16(b + 22) ? rd16(b + 22) : rd32(b + 36);
		if (bps < 512 || spc == 0 || fatSz == 0 || totSec == 0) return false;
		u32 rootSecs = (rootEnts * 32 + bps - 1) / bps;
		u64 meta = (u64)rsvd + (u64)nfats * fatSz + rootSecs;
		if (totSec <= meta) return false;
		clusCount = (u32)((totSec - meta) / spc);
		type = clusCount < 4085 ? 12 : (clusCount < 65525 ? 16 : 32);
		rootClus = type == 32 ? rd32(b + 44) : 0;
		clusSize = bps * spc;
		rootDirOff = base + ((u64)rsvd + (u64)nfats * fatSz) * bps;
		dataOff = rootDirOff + (u64)rootSecs * bps;
		u64 fatBytes = (u64)fatSz * bps;
		if (fatBytes > ((u64)1 << 31)) return false;
		fat.assign((size_t)fatBytes + 8, 0);
		for (u64 done = 0; done < fatBytes; done += 4 << 20)
			src.Read(base + (u64)rsvd * bps + done, fat.data() + done, (size_t)min<u64>(4 << 20, fatBytes - done));
		return true;
	}

	void Scan()
	{
		vector<u8> root;
		if (type == 32)
		{
			visited.insert(rootClus);
			root = ReadChain(rootClus);
		}
		else
		{
			root.resize((size_t)rootEnts * 32);
			src.Read(rootDirOff, root.data(), root.size());
		}
		ParseDir(root, "/", 0, false, rootClus);
	}

	void BuildAlloc(AllocMap& m) const
	{
		m.start = base;
		m.end = base + volSize;
		m.dataOff = dataOff;
		m.clusSize = clusSize;
		m.count = clusCount;
		m.bits.assign((size_t)(clusCount / 8 + 1), 0);
		for (u32 c = 2; c < clusCount + 2; c++)
		{
			if (Entry(c) != 0)
			{
				u32 i = c - 2;
				m.bits[i >> 3] |= (u8)(1 << (i & 7));
			}
		}
	}

private:
	bool Valid(u32 c) const		{ return c >= 2 && c < clusCount + 2; }
	u64 ClusOff(u32 c) const	{ return dataOff + (u64)(c - 2) * clusSize; }

	u32 Entry(u32 c) const
	{
		if (type == 32)
		{
			if ((u64)c * 4 + 4 > fat.size()) return 0x0FFFFFFF;
			return rd32(&fat[(size_t)c * 4]) & 0x0FFFFFFF;
		}
		if (type == 16)
		{
			if ((u64)c * 2 + 2 > fat.size()) return 0xFFFF;
			return rd16(&fat[(size_t)c * 2]);
		}
		size_t o = c + c / 2;
		if (o + 2 > fat.size()) return 0xFFF;
		u16 v = rd16(&fat[o]);
		return (c & 1) ? (v >> 4) : (v & 0xFFF);
	}

	bool IsEnd(u32 v) const
	{
		if (type == 32) return v >= 0x0FFFFFF7;
		if (type == 16) return v >= 0xFFF7;
		return v >= 0xFF7;
	}

	// 살아 있는 디렉터리: FAT 체인을 따라 읽는다
	vector<u8> ReadChain(u32 start)
	{
		vector<u8> d;
		u32 c = start;
		for (u32 n = 0; Valid(c) && n < clusCount && d.size() < (64u << 20); n++)
		{
			size_t at = d.size();
			d.resize(at + clusSize);
			src.Read(ClusOff(c), d.data() + at, clusSize);
			c = Entry(c);
			if (IsEnd(c)) break;
		}
		return d;
	}

	// 삭제된 디렉터리: 체인이 지워졌으므로 비어 있는 클러스터를 연속으로 읽는다
	vector<u8> ReadDeletedDir(u32 start)
	{
		vector<u8> d;
		for (u32 c = start, n = 0; Valid(c) && n < 256; c++, n++)
		{
			if (Entry(c) != 0) break;
			size_t at = d.size();
			d.resize(at + clusSize);
			src.Read(ClusOff(c), d.data() + at, clusSize);
			bool ended = false;
			for (size_t i = at; i < d.size(); i += 32)
			{
				if (d[i] == 0) { ended = true; break; }
			}
			if (ended) break;
		}
		// 첫 엔트리가 "." 이 아니면 이미 다른 데이터로 덮인 것이다
		if (d.size() < 32 || memcmp(d.data(), ".          ", 11) != 0 || !(d[11] & 0x10)) d.clear();
		return d;
	}

	string ShortName(const u8* e, bool del) const
	{
		string bse, ext;
		for (int i = 0; i < 8; i++) bse += (char)e[i];
		for (int i = 8; i < 11; i++) ext += (char)e[i];
		if (del) bse[0] = '_';								// 삭제 시 첫 글자는 사라진다
		else if ((u8)bse[0] == 0x05) bse[0] = (char)0xE5;
		while (!bse.empty() && bse.back() == ' ') bse.pop_back();
		while (!ext.empty() && ext.back() == ' ') ext.pop_back();
		if (e[12] & 0x08) for (char& c : bse) c = (char)tolower((unsigned char)c);
		if (e[12] & 0x10) for (char& c : ext) c = (char)tolower((unsigned char)c);
		string raw = ext.empty() ? bse : bse + "." + ext;
		bool ascii = true;
		for (unsigned char c : raw) if (c >= 0x80) ascii = false;
		if (ascii) return raw;
#ifdef _WIN32
		// 한글 등 OEM 코드페이지 문자를 유니코드로 바꾼다
		wchar_t w[64];
		int n = MultiByteToWideChar(CP_OEMCP, 0, raw.c_str(), (int)raw.size(), w, 63);
		if (n > 0)
		{
			w[n] = 0;
			return Narrow(w);
		}
#endif
		for (char& c : raw) if ((unsigned char)c >= 0x80) c = '_';
		return raw;
	}

	// 윈도우 2000/XP 는 FAT32 에서 삭제 시 시작 클러스터의 상위 16비트를 0 으로 지운다.
	// 하위 16비트만으로 가리킨 곳이 사용 중이면, 비어 있는 후보 중 부모 디렉터리와 가까운 것을 고른다.
	u32 GuessStart(u32 c, u32 parent, string& note) const
	{
		// 최신 윈도우는 상위 비트를 보존하므로, 상위가 0 이고 부모 디렉터리가 65536번 이후에 있을 때만 추측한다
		if (type != 32 || (c >> 16) != 0 || (parent >> 16) == 0) return c;
		if (Valid(c) && Entry(c) == 0) return c;
		u32 lo = c & 0xFFFF, best = 0, bestDist = 0xFFFFFFFF, want = parent >> 16;
		for (u32 hi = 0; hi <= ((clusCount + 1) >> 16); hi++)
		{
			u32 cand = (hi << 16) | lo;
			if (!Valid(cand) || Entry(cand) != 0) continue;
			u32 dist = hi > want ? hi - want : want - hi;
			if (dist < bestDist) { bestDist = dist; best = cand; }
		}
		if (best && best != c)
		{
			note += " start-cluster-high-word-guessed";
			return best;
		}
		return c;
	}

	void AddDeleted(const u8* e, const string& name, const string& path, u32 parent)
	{
		Item it;
		it.part = part;
		it.method = "fat";
		it.name = name;
		it.path = path + name;
		it.size = rd32(e + 28);
		it.created = DosTime(rd16(e + 16), rd16(e + 14));
		it.modified = DosTime(rd16(e + 24), rd16(e + 22));
		it.accessed = DosTime(rd16(e + 18), 0);
		u32 c = rd16(e + 26);
		if (type == 32) c |= (u32)rd16(e + 20) << 16;
		vector<Extent> ext;
		if (it.size == 0)
		{
			it.status = "empty";
		}
		else
		{
			c = GuessStart(c, parent, it.note);
			if (!Valid(c))
			{
				it.status = "overwritten";
				it.note += " invalid-start-cluster";
			}
			else if (Entry(c) != 0)
			{
				it.status = "overwritten";
				it.offset = ClusOff(c);
				it.note += " start-cluster-reused";
			}
			else
			{
				it.offset = ClusOff(c);
				u64 need = ((u64)it.size + clusSize - 1) / clusSize, got = 0;
				bool skipped = false;
				for (u32 k = c; got < need && Valid(k); k++)
				{
					if (Entry(k) != 0) { skipped = true; continue; }
					u64 off = ClusOff(k);
					if (!ext.empty() && ext.back().off + ext.back().len == off)	ext.back().len += clusSize;
					else														ext.push_back({ off, clusSize, false });
					got++;
				}
				if (got < need)
				{
					it.status = "partial";
					it.note += " not-enough-free-clusters";
				}
				else
				{
					// 시작 위치를 추측한 경우에는 내용이 맞는지 보장할 수 없다
					it.status = it.note.find("guessed") != string::npos ? "partial" : "good";
					if (skipped) it.note += " skipped-used-clusters(fragmentation-possible)";
				}
			}
		}
		Emit(src, it, ext, NULL);
	}

	void ParseDir(const vector<u8>& d, const string& path, int depth, bool deletedDir, u32 dirClus)
	{
		static const int lfnOff[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
		vector<vector<u16>> lfn;
		bool lfnDel = false;
		for (size_t i = 0; i + 32 <= d.size(); i += 32)
		{
			const u8* e = &d[i];
			if (e[0] == 0) break;
			bool del = e[0] == 0xE5;
			if ((e[11] & 0x3F) == 0x0F)
			{
				// 긴 파일 이름(LFN) 조각. 물리적으로는 마지막 조각이 먼저 나온다.
				if (!lfn.empty() && lfnDel != del) lfn.clear();
				if (!del && (e[0] & 0x40)) lfn.clear();
				lfnDel = del;
				vector<u16> p;
				for (int k = 0; k < 13; k++) p.push_back(rd16(e + lfnOff[k]));
				lfn.push_back(p);
				continue;
			}
			string name;
			if (!lfn.empty() && lfnDel == del)
			{
				vector<u16> full;
				for (size_t k = lfn.size(); k-- > 0; )
					for (u16 ch : lfn[k]) full.push_back(ch);
				size_t n = 0;
				while (n < full.size() && full[n] != 0 && full[n] != 0xFFFF) n++;
				name = Utf16ToUtf8(full.data(), n);
			}
			lfn.clear();
			if (e[11] & 0x08) continue;				// 볼륨 레이블
			if (e[0] == '.') continue;				// "." 과 ".."
			if (name.empty()) name = ShortName(e, del);
			u32 c = rd16(e + 26);
			if (type == 32) c |= (u32)rd16(e + 20) << 16;
			if (e[11] & 0x10)
			{
				if (depth >= 32 || !Valid(c) || !visited.insert(c).second) continue;
				if (del || deletedDir)
				{
					vector<u8> sub = ReadDeletedDir(c);
					if (!sub.empty()) ParseDir(sub, path + name + "/", depth + 1, true, c);
				}
				else
				{
					ParseDir(ReadChain(c), path + name + "/", depth + 1, false, c);
				}
			}
			else if (del || deletedDir)
			{
				AddDeleted(e, name, path, dirClus);
			}
		}
	}
};

// ───────────────────────── exFAT ─────────────────────────
/*
	exFAT 는 삭제 시 엔트리 종류 값의 최상위 비트만 끈다(0x85→0x05, 0xC0→0x40, 0xC1→0x41).
	시작 클러스터, 길이, 이름이 그대로 남으므로 할당 비트맵만 확인하면 된다.
*/
class ExfatVolume
{
private:
	Source&		src;
	int			part;
	u64			base, volSize, fatOff, heapOff;
	u32			bps, clusSize, clusCount, rootClus;
	vector<u8>	fat, bitmap;
	set<u32>	visited;

public:
	ExfatVolume(Source& _src, int _part, u64 _base, u64 _size) : src(_src), part(_part), base(_base), volSize(_size) {}

public:
	bool Load()
	{
		u8 b[512];
		src.Read(base, b, 512);
		if (b[108] < 9 || b[108] > 12 || b[109] > 25) return false;
		bps = 1u << b[108];
		clusSize = bps << b[109];
		fatOff = base + (u64)rd32(b + 80) * bps;
		heapOff = base + (u64)rd32(b + 88) * bps;
		clusCount = rd32(b + 92);
		rootClus = rd32(b + 96);
		u64 fatBytes = ((u64)clusCount + 2) * 4;
		if (clusCount == 0 || fatBytes > ((u64)1 << 31)) return false;
		fat.assign((size_t)fatBytes, 0);
		for (u64 done = 0; done < fatBytes; done += 4 << 20)
			src.Read(fatOff + done, fat.data() + done, (size_t)min<u64>(4 << 20, fatBytes - done));
		return Valid(rootClus);
	}

	void Scan()
	{
		visited.insert(rootClus);
		vector<u8> root = ReadClusters(rootClus, 0, false);
		// 할당 비트맵(종류 0x81)을 먼저 읽는다
		for (size_t i = 0; i + 32 <= root.size() && root[i] != 0; i += 32)
		{
			if (root[i] == 0x81)
			{
				u32 c = rd32(&root[i + 20]);
				u64 len = rd64(&root[i + 24]);
				if (Valid(c) && len <= ((u64)1 << 30))
				{
					bitmap = ReadClusters(c, len, false);
					if (bitmap.size() < len) bitmap = ReadClusters(c, len, true);
				}
				break;
			}
		}
		ParseDir(root, "/", 0, false);
	}

	void BuildAlloc(AllocMap& m) const
	{
		m.start = base;
		m.end = base + volSize;
		m.dataOff = heapOff;
		m.clusSize = clusSize;
		m.count = min<u64>(clusCount, (u64)bitmap.size() * 8);
		m.bits = bitmap;
	}

private:
	bool Valid(u32 c) const		{ return c >= 2 && c < clusCount + 2; }
	u64 ClusOff(u32 c) const	{ return heapOff + (u64)(c - 2) * clusSize; }
	u32 Entry(u32 c) const		{ return rd32(&fat[(size_t)c * 4]); }

	bool Used(u32 c) const
	{
		u32 i = c - 2;
		if ((size_t)(i >> 3) >= bitmap.size()) return false;
		return (bitmap[i >> 3] >> (i & 7)) & 1;
	}

	// contiguous=true 면 연속 클러스터, 아니면 FAT 체인을 따라 읽는다. len=0 이면 체인 끝까지.
	vector<u8> ReadClusters(u32 start, u64 len, bool contiguous)
	{
		vector<u8> d;
		u64 limit = len ? len : (64u << 20);
		u32 c = start;
		for (u32 n = 0; Valid(c) && d.size() < limit && n < clusCount; n++)
		{
			size_t at = d.size();
			d.resize(at + clusSize);
			src.Read(ClusOff(c), d.data() + at, clusSize);
			if (contiguous)
			{
				c++;
			}
			else
			{
				c = Entry(c);
				if (c >= 0xFFFFFFF7) break;
			}
		}
		if (len && d.size() > len) d.resize((size_t)len);
		return d;
	}

	static string Stamp(u32 ts)		{ return DosTime((u16)(ts >> 16), (u16)(ts & 0xFFFF)); }

	void ParseDir(const vector<u8>& d, const string& path, int depth, bool deletedDir)
	{
		for (size_t i = 0; i + 32 <= d.size(); i += 32)
		{
			const u8* e = &d[i];
			if (e[0] == 0) break;
			if ((e[0] & 0x7F) != 0x05) continue;			// 파일 엔트리가 아니면 건너뜀
			bool del = !(e[0] & 0x80);
			size_t sc = e[1];
			if (sc < 2 || i + 32 * (sc + 1) > d.size()) continue;
			const u8* st = e + 32;
			if ((st[0] & 0x7F) != 0x40) continue;			// 스트림 확장 엔트리
			u16 attrs = rd16(e + 4);
			u8 flags = st[1];
			size_t nameLen = st[3];
			u32 first = rd32(st + 20);
			u64 len = rd64(st + 24);
			vector<u16> nm;
			for (size_t k = 2; k <= sc && nm.size() < nameLen; k++)
			{
				const u8* ne = e + 32 * k;
				if ((ne[0] & 0x7F) != 0x41) break;
				for (int j = 0; j < 15 && nm.size() < nameLen; j++) nm.push_back(rd16(ne + 2 + j * 2));
			}
			string name = Utf16ToUtf8(nm.data(), nm.size());
			if (name.empty()) name = "noname";
			bool noChain = (flags & 2) != 0;
			i += 32 * sc;

			if (attrs & 0x10)
			{
				if (depth >= 32 || !Valid(first) || len == 0 || len > (64u << 20) || !visited.insert(first).second) continue;
				bool dead = del || deletedDir;
				if (dead && Used(first)) continue;			// 이미 다른 데이터가 차지함
				ParseDir(ReadClusters(first, len, noChain || dead), path + name + "/", depth + 1, dead);
				continue;
			}
			if (!del && !deletedDir) continue;

			Item it;
			it.part = part;
			it.method = "exfat";
			it.name = name;
			it.path = path + name;
			it.size = len;
			it.created = Stamp(rd32(e + 8));
			it.modified = Stamp(rd32(e + 12));
			it.accessed = Stamp(rd32(e + 16));
			vector<Extent> ext;
			if (len == 0)
			{
				it.status = "empty";
			}
			else if (!Valid(first))
			{
				it.status = "overwritten";
				it.note += " invalid-start-cluster";
			}
			else
			{
				it.offset = ClusOff(first);
				u64 need = (len + clusSize - 1) / clusSize;
				vector<u32> cl;
				if (!noChain)
				{
					// FAT 체인이 남아 있으면 조각난 파일도 정확히 복구된다
					u32 c = first;
					while (Valid(c) && cl.size() < need)
					{
						cl.push_back(c);
						c = Entry(c);
					}
					if (cl.size() != need)
					{
						cl.clear();
						it.note += " fat-chain-lost(assumed-contiguous)";
					}
				}
				if (cl.empty())
				{
					for (u64 k = 0; k < need && Valid(first + (u32)k); k++) cl.push_back(first + (u32)k);
				}
				u64 used = 0;
				for (u32 c : cl)
				{
					if (Used(c)) used++;
					u64 off = ClusOff(c);
					if (!ext.empty() && ext.back().off + ext.back().len == off)	ext.back().len += clusSize;
					else														ext.push_back({ off, clusSize, false });
				}
				if (Used(first) || used == cl.size())
				{
					it.status = "overwritten";
					it.note += " clusters-reused";
				}
				else if (used > 0 || cl.size() < need)
				{
					it.status = "partial";
					it.note += " some-clusters-reused";
				}
				else
				{
					it.status = "good";
				}
			}
			Emit(src, it, ext, NULL);
		}
	}
};

// ───────────────────────── NTFS ─────────────────────────
/*
	NTFS 는 모든 파일 정보를 MFT 레코드에 둔다. 파일을 지워도 레코드의 "사용 중" 플래그만 꺼지고
	이름, 시간, 데이터 런(클러스터 위치 목록)은 레코드가 재사용될 때까지 남는다.
	조각난 파일도 데이터 런 덕분에 정확히 복구할 수 있다.
*/
class NtfsVolume
{
private:
	struct Run
	{
		u64		lcn;
		u64		len;		// 클러스터 수
		bool	sparse;
	};
	struct DirInfo
	{
		string	name;
		u64		parent;
	};
	struct Pending
	{
		Item			it;
		u64				parent;
		vector<Run>		runs;
		vector<u8>		resident;
		bool			isResident;
	};

private:
	Source&						src;
	int							part;
	u64							base, volSize, totalClus, mftSize;
	u32							bps, clusSize, recSize;
	vector<Run>					mftRuns;
	vector<u8>					bitmap;
	unordered_map<u64, DirInfo>	dirs;

public:
	NtfsVolume(Source& _src, int _part, u64 _base, u64 _size) : src(_src), part(_part), base(_base), volSize(_size) {}

public:
	bool Load()
	{
		u8 b[512];
		src.Read(base, b, 512);
		bps = rd16(b + 0x0B);
		u32 spc = b[0x0D];
		if (spc > 128) spc = 1u << (256 - spc);
		if (bps < 512 || bps > 4096 || spc == 0) return false;
		clusSize = bps * spc;
		totalClus = rd64(b + 0x28) / spc;
		u64 mftLcn = rd64(b + 0x30);
		int c = (int8_t)b[0x40];
		recSize = c > 0 ? (u32)c * clusSize : 1u << (-c);
		if (recSize < 512 || recSize > 65536) return false;

		vector<u8> rec(recSize);
		src.Read(base + mftLcn * clusSize, rec.data(), recSize);
		if (!Fixup(rec)) return false;
		bool res = false;
		vector<u8> dummy;
		u16 flags = 0;
		mftSize = 0;
		if (!FindData(rec, mftRuns, dummy, res, mftSize, flags) || res || mftRuns.empty()) return false;
		return true;
	}

	void Scan()
	{
		// $Bitmap(레코드 6): 클러스터 사용 여부
		{
			vector<u8> rec;
			vector<Run> runs;
			vector<u8> rd;
			bool res = false;
			u64 size = 0;
			u16 flags = 0;
			if (ReadRecord(6, rec) && FindData(rec, runs, rd, res, size, flags) && size <= ((u64)1 << 31))
			{
				if (res)	bitmap = rd;
				else		bitmap = ReadRuns(runs, size);
			}
		}

		u64 nrec = mftSize / recSize;
		vector<Pending> pend;
		vector<u8> chunk;
		u64 recNo = 0, perClus = 0;
		(void)perClus;
		for (const Run& r : mftRuns)
		{
			u64 bytes = r.len * clusSize;
			for (u64 done = 0; done < bytes && recNo < nrec; )
			{
				size_t n = (size_t)min<u64>((u64)recSize * 1024, bytes - done);
				n -= n % recSize;
				if (n == 0) break;
				chunk.resize(n);
				if (r.sparse)	memset(chunk.data(), 0, n);
				else			src.Read(base + r.lcn * clusSize + done, chunk.data(), n);
				for (size_t o = 0; o + recSize <= n && recNo < nrec; o += recSize, recNo++)
				{
					if (memcmp(&chunk[o], "FILE", 4) != 0) continue;
					vector<u8> rec(chunk.begin() + o, chunk.begin() + o + recSize);
					if (!Fixup(rec)) continue;
					HandleRecord(recNo, rec, pend);
				}
				done += n;
				if ((recNo & 0x3FFF) == 0) Progress((int)(recNo * 100 / max<u64>(nrec, 1)), "ntfs-mft");
			}
		}

		for (Pending& p : pend)
		{
			p.it.path = ResolvePath(p.parent) + p.it.name;
			vector<Extent> ext;
			if (p.it.status.empty())
			{
				if (p.isResident)
				{
					p.it.status = p.it.size ? "good" : "empty";
					p.it.note += " resident-in-mft";
				}
				else if (p.it.size == 0 || p.runs.empty())
				{
					p.it.status = "empty";
				}
				else
				{
					u64 total = 0, used = 0;
					for (const Run& r : p.runs)
					{
						ext.push_back({ base + r.lcn * clusSize, r.len * clusSize, r.sparse });
						if (r.sparse) continue;
						if (p.it.offset == 0) p.it.offset = base + r.lcn * clusSize;
						for (u64 k = 0; k < r.len; k++)
						{
							total++;
							if (Used(r.lcn + k)) used++;
						}
					}
					if (total > 0 && used == total)
					{
						p.it.status = "overwritten";
						p.it.note += " clusters-reused";
					}
					else if (used > 0)
					{
						p.it.status = "partial";
						p.it.note += " some-clusters-reused";
					}
					else
					{
						p.it.status = "good";
					}
					if (p.runs.size() > 1) p.it.note += " fragmented(" + to_string(p.runs.size()) + "-runs)";
				}
			}
			Emit(src, p.it, ext, p.isResident ? &p.resident : NULL);
		}
	}

	void BuildAlloc(AllocMap& m) const
	{
		m.start = base;
		m.end = base + volSize;
		m.dataOff = base;
		m.clusSize = clusSize;
		m.count = min<u64>(totalClus, (u64)bitmap.size() * 8);
		m.bits = bitmap;
	}

private:
	bool Used(u64 lcn) const
	{
		if ((lcn >> 3) >= bitmap.size()) return false;
		return (bitmap[(size_t)(lcn >> 3)] >> (lcn & 7)) & 1;
	}

	// 레코드 각 섹터 끝 2바이트에 들어 있는 검증값을 원래 값으로 되돌린다
	bool Fixup(vector<u8>& rec) const
	{
		if (memcmp(rec.data(), "FILE", 4) != 0) return false;
		u32 off = rd16(&rec[4]), cnt = rd16(&rec[6]);
		if (cnt < 1 || off + cnt * 2 > rec.size()) return false;
		for (u32 i = 1; i < cnt; i++)
		{
			size_t end = (size_t)i * 512;
			if (end > rec.size()) break;
			if (rd16(&rec[end - 2]) != rd16(&rec[off])) return false;		// 손상된 레코드
			rec[end - 2] = rec[off + i * 2];
			rec[end - 1] = rec[off + i * 2 + 1];
		}
		return true;
	}

	bool DecodeRuns(const u8* p, const u8* end, vector<Run>& runs) const
	{
		long long lcn = 0;
		while (p < end && *p)
		{
			int ls = *p & 15, os = *p >> 4;
			p++;
			if (ls == 0 || ls > 8 || os > 8 || p + ls + os > end) return false;
			u64 len = 0;
			for (int i = 0; i < ls; i++) len |= (u64)p[i] << (8 * i);
			p += ls;
			long long delta = 0;
			for (int i = 0; i < os; i++) delta |= (long long)p[i] << (8 * i);
			if (os > 0 && os < 8 && (p[os - 1] & 0x80)) delta -= (long long)1 << (8 * os);	// 부호 확장
			p += os;
			if (os == 0)
			{
				runs.push_back({ 0, len, true });
			}
			else
			{
				lcn += delta;
				if (lcn < 0 || (u64)lcn + len > totalClus + 1) return false;
				runs.push_back({ (u64)lcn, len, false });
			}
		}
		return true;
	}

	// 이름 없는 $DATA 속성을 찾는다
	bool FindData(const vector<u8>& rec, vector<Run>& runs, vector<u8>& resident, bool& isRes, u64& size, u16& flags) const
	{
		size_t off = rd16(&rec[0x14]);
		while (off + 16 <= rec.size())
		{
			u32 type = rd32(&rec[off]);
			if (type == 0xFFFFFFFF) break;
			u32 len = rd32(&rec[off + 4]);
			if (len < 16 || off + len > rec.size()) break;
			const u8* a = &rec[off];
			if (type == 0x80 && a[9] == 0)
			{
				flags = rd16(a + 12);
				if (a[8] == 0)
				{
					u32 clen = rd32(a + 16), coff = rd16(a + 20);
					if (coff + clen > len) return false;
					isRes = true;
					resident.assign(a + coff, a + coff + clen);
					size = clen;
					return true;
				}
				if (len < 0x40) return false;
				isRes = false;
				size = rd64(a + 0x30);
				u32 roff = rd16(a + 0x20);
				if (roff >= len) return false;
				return DecodeRuns(a + roff, a + len, runs);
			}
			off += len;
		}
		return false;
	}

	vector<u8> ReadRuns(const vector<Run>& runs, u64 size)
	{
		vector<u8> d((size_t)size, 0);
		u64 pos = 0;
		for (const Run& r : runs)
		{
			u64 n = min(r.len * clusSize, size - pos);
			if (!r.sparse)
			{
				for (u64 done = 0; done < n; done += 4 << 20)
					src.Read(base + r.lcn * clusSize + done, d.data() + pos + done, (size_t)min<u64>(4 << 20, n - done));
			}
			pos += n;
			if (pos >= size) break;
		}
		return d;
	}

	bool ReadRecord(u64 no, vector<u8>& rec)
	{
		u64 want = no * recSize, pos = 0;
		for (const Run& r : mftRuns)
		{
			u64 bytes = r.len * clusSize;
			if (want < pos + bytes)
			{
				if (r.sparse) return false;
				rec.resize(recSize);
				src.Read(base + r.lcn * clusSize + (want - pos), rec.data(), recSize);
				return Fixup(rec);
			}
			pos += bytes;
		}
		return false;
	}

	void HandleRecord(u64 recNo, const vector<u8>& rec, vector<Pending>& pend)
	{
		u16 rflags = rd16(&rec[0x16]);
		bool inUse = rflags & 1, isDir = rflags & 2;
		if ((rd64(&rec[0x20]) & 0xFFFFFFFFFFFFULL) != 0) return;		// 확장 레코드(본 레코드가 따로 있음)

		string name, created, modified, accessed, changed;
		u64 parent = 5, fnSize = 0;
		int bestNs = -1;
		bool hasAttrList = false;
		size_t off = rd16(&rec[0x14]);
		while (off + 16 <= rec.size())
		{
			u32 type = rd32(&rec[off]);
			if (type == 0xFFFFFFFF) break;
			u32 len = rd32(&rec[off + 4]);
			if (len < 16 || off + len > rec.size()) break;
			const u8* a = &rec[off];
			if (a[8] == 0)
			{
				u32 clen = rd32(a + 16), coff = rd16(a + 20);
				if (coff + clen <= len)
				{
					const u8* c = a + coff;
					if (type == 0x10 && clen >= 32)
					{
						created = FileTime(rd64(c));
						modified = FileTime(rd64(c + 8));
						changed = FileTime(rd64(c + 16));
						accessed = FileTime(rd64(c + 24));
					}
					else if (type == 0x30 && clen >= 0x42)
					{
						u32 nl = c[0x40];
						int ns = c[0x41];
						// 8.3 전용 이름(네임스페이스 2)보다 긴 이름을 우선한다
						int rank = ns == 2 ? 0 : 1;
						if (0x42 + nl * 2 <= clen && rank > bestNs)
						{
							bestNs = rank;
							vector<u16> w(nl);
							if (nl) memcpy(w.data(), c + 0x42, nl * 2);
							name = Utf16ToUtf8(w.data(), nl);
							parent = rd64(c) & 0xFFFFFFFFFFFFULL;
							fnSize = rd64(c + 0x30);
						}
					}
				}
			}
			if (type == 0x20) hasAttrList = true;
			off += len;
		}
		if (name.empty()) return;
		if (isDir)
		{
			dirs[recNo] = { name, parent };
			return;
		}
		if (inUse) return;

		Pending p;
		p.parent = parent;
		p.isResident = false;
		p.it.part = part;
		p.it.method = "ntfs";
		p.it.name = name;
		p.it.created = created;
		p.it.modified = modified;
		p.it.accessed = accessed;
		p.it.changed = changed;
		p.it.note = " mft-record-" + to_string(recNo);
		u64 size = 0;
		u16 flags = 0;
		if (FindData(rec, p.runs, p.resident, p.isResident, size, flags))
		{
			p.it.size = size;
			if (flags & 0x00FF)
			{
				p.it.status = "unsupported";
				p.it.note += " ntfs-compressed";
			}
			if (flags & 0x4000) p.it.note += " efs-encrypted(raw-ciphertext)";
		}
		else
		{
			p.it.size = fnSize;
			p.it.status = hasAttrList ? "unsupported" : "empty";
			p.it.note += hasAttrList ? " data-in-extension-record" : " no-data-attribute";
		}
		pend.push_back(p);
	}

	string ResolvePath(u64 parent) const
	{
		string path = "/";
		for (int depth = 0; depth < 64 && parent != 5; depth++)
		{
			auto f = dirs.find(parent);
			if (f == dirs.end())
			{
				path = "/[orphan]" + path;
				break;
			}
			path = "/" + f->second.name + path;
			if (f->second.parent == parent) break;
			parent = f->second.parent;
		}
		return path;
	}
};

// ───────────────────────── 파티션 탐지 ─────────────────────────

struct Part
{
	u64		start;
	u64		size;
	string	fs;
	string	scheme;
};

static string DetectFs(Source& src, u64 off)
{
	u8 b[512];
	if (off >= src.Size()) return "";
	src.Read(off, b, 512);
	if (memcmp(b + 3, "NTFS    ", 8) == 0) return "NTFS";
	if (memcmp(b + 3, "EXFAT   ", 8) == 0) return "exFAT";
	u16 bps = rd16(b + 11);
	u8 spc = b[13];
	bool fat = b[510] == 0x55 && b[511] == 0xAA && (b[0] == 0xEB || b[0] == 0xE9)
		&& (bps == 512 || bps == 1024 || bps == 2048 || bps == 4096)
		&& spc != 0 && (spc & (spc - 1)) == 0
		&& (b[16] == 1 || b[16] == 2) && rd16(b + 14) != 0
		&& (rd16(b + 19) != 0 || rd32(b + 32) != 0)
		&& (rd16(b + 22) != 0 || rd32(b + 36) != 0);
	return fat ? "FAT" : "";
}

static vector<Part> FindPartitions(Source& src)
{
	vector<Part> parts;
	string whole = DetectFs(src, 0);
	if (!whole.empty())
	{
		parts.push_back({ 0, src.Size(), whole, "none" });
		return parts;
	}
	u8 b[512];
	src.Read(0, b, 512);
	if (b[510] == 0x55 && b[511] == 0xAA)
	{
		bool gpt = false;
		for (int i = 0; i < 4; i++)
		{
			const u8* e = b + 446 + 16 * i;
			u8 type = e[4];
			u64 lba = rd32(e + 8), cnt = rd32(e + 12);
			if (type == 0) continue;
			if (type == 0xEE) { gpt = true; break; }
			if (type == 0x05 || type == 0x0F || type == 0x85)
			{
				// 확장 파티션 안의 논리 드라이브 체인
				u64 extStart = lba, ebr = lba;
				for (int n = 0; n < 64 && ebr * 512 < src.Size(); n++)
				{
					u8 x[512];
					src.Read(ebr * 512, x, 512);
					if (x[510] != 0x55 || x[511] != 0xAA) break;
					if (x[446 + 4] != 0)
					{
						u64 s = (ebr + rd32(x + 446 + 8)) * 512;
						parts.push_back({ s, (u64)rd32(x + 446 + 12) * 512, DetectFs(src, s), "mbr-logical" });
					}
					if (x[462 + 4] == 0 || rd32(x + 462 + 8) == 0) break;
					ebr = extStart + rd32(x + 462 + 8);
				}
				continue;
			}
			if (lba * 512 < src.Size() && cnt > 0)
				parts.push_back({ lba * 512, cnt * 512, DetectFs(src, lba * 512), "mbr" });
		}
		if (gpt)
		{
			parts.clear();
			for (u32 ss : { 512u, 4096u })
			{
				vector<u8> h(ss);
				src.Read(ss, h.data(), ss);
				if (memcmp(h.data(), "EFI PART", 8) != 0) continue;
				u64 entLba = rd64(&h[72]);
				u32 num = rd32(&h[80]), esz = rd32(&h[84]);
				if (esz < 128 || esz > 4096 || num > 1024) break;
				vector<u8> tbl((size_t)num * esz);
				src.Read(entLba * ss, tbl.data(), tbl.size());
				for (u32 i = 0; i < num; i++)
				{
					const u8* e = &tbl[(size_t)i * esz];
					bool empty = true;
					for (int k = 0; k < 16; k++) if (e[k]) empty = false;
					if (empty) continue;
					u64 first = rd64(e + 32), last = rd64(e + 40);
					if (last < first || first * ss >= src.Size()) continue;
					parts.push_back({ first * ss, (last - first + 1) * ss, DetectFs(src, first * ss), "gpt" });
				}
				break;
			}
		}
	}
	for (Part& p : parts)
	{
		if (p.start + p.size > src.Size()) p.size = src.Size() - p.start;
	}
	return parts;
}

// ───────────────────────── 시그니처 카빙 ─────────────────────────
/*
	파일 시스템 기록이 완전히 사라져도 데이터 자체는 남아 있는 경우가 많다.
	섹터 경계마다 파일 머리말(시그니처)을 확인하고, 형식별 구조를 따라가 정확한 끝을 찾는다.
	조각난 파일은 이 방식으로 완전하게 복구되지 않는다.
*/
static u64 g_maxCarve = (u64)512 << 20;

static u64 CarveJpeg(Reader& r, u64 s)
{
	u64 p = s + 2;
	bool sos = false;
	u8 b[4];
	for (int seg = 0; seg < 4096; seg++)
	{
		if (!r.Get(p, b, 4) || b[0] != 0xFF) return 0;
		u8 m = b[1];
		if (m == 0xFF) { p++; continue; }
		if (m == 0xD9) return sos ? p + 2 - s : 0;
		if (m == 0xD8 || m == 0x01 || (m >= 0xD0 && m <= 0xD7)) { p += 2; continue; }
		if (m < 0xC0) return 0;
		u32 len = be16(b + 2);
		if (len < 2) return 0;
		p += 2 + len;
		if (m != 0xDA) continue;
		// 압축 데이터: 다음 마커가 나올 때까지 훑는다
		sos = true;
		vector<u8> buf(65536);
		bool found = false;
		while (!found)
		{
			if (p - s > g_maxCarve || p + 2 > r.Size()) return 0;
			size_t n = (size_t)min<u64>(buf.size(), r.Size() - p);
			if (n < 2 || !r.Get(p, buf.data(), n)) return 0;
			size_t i = 0;
			for (; i + 1 < n; i++)
			{
				if (buf[i] != 0xFF) continue;
				u8 x = buf[i + 1];
				if (x == 0x00 || x == 0xFF || (x >= 0xD0 && x <= 0xD7)) continue;
				found = true;
				break;
			}
			p += i;
		}
	}
	return 0;
}

static u64 CarvePng(Reader& r, u64 s)
{
	u64 p = s + 8;
	u8 b[8];
	for (int n = 0; n < 1000000; n++)
	{
		if (!r.Get(p, b, 8)) return 0;
		u32 len = be32(b);
		if (len > 0x7FFFFFFF) return 0;
		for (int i = 4; i < 8; i++) if (!isalpha(b[i])) return 0;
		if (n == 0 && (memcmp(b + 4, "IHDR", 4) != 0 || len != 13)) return 0;
		p += 12 + (u64)len;
		if (p - s > g_maxCarve) return 0;
		if (memcmp(b + 4, "IEND", 4) == 0) return p - s;
	}
	return 0;
}

static u64 CarveGif(Reader& r, u64 s)
{
	u8 h[13];
	if (!r.Get(s, h, 13)) return 0;
	u64 p = s + 13;
	if (h[10] & 0x80) p += 3 * ((u64)2 << (h[10] & 7));
	int images = 0;
	for (int n = 0; n < 1000000 && p - s <= g_maxCarve; n++)
	{
		int t = r.Byte(p);
		if (t == 0x3B) return images ? p + 1 - s : 0;
		if (t == 0x21)
		{
			p += 2;
		}
		else if (t == 0x2C)
		{
			u8 d[10];
			if (!r.Get(p, d, 10)) return 0;
			p += 10;
			if (d[9] & 0x80) p += 3 * ((u64)2 << (d[9] & 7));
			p += 1;
			images++;
		}
		else
		{
			return 0;
		}
		for (;;)
		{
			int sz = r.Byte(p);
			if (sz < 0) return 0;
			p += 1 + sz;
			if (sz == 0) break;
		}
	}
	return 0;
}

static u64 CarvePdf(Reader& r, u64 s)
{
	// 마지막 %%EOF 를 찾는다. startxref 가 올바른 위치를 가리키는 것만 인정한다.
	u64 best = 0;
	vector<u8> buf((1 << 20) + 16);
	for (u64 p = s; p < r.Size() && p - s < g_maxCarve; p += 1 << 20)
	{
		size_t n = (size_t)min<u64>(buf.size(), r.Size() - p);
		if (!r.Get(p, buf.data(), n)) break;
		size_t lim = min<size_t>(n, 1 << 20);
		for (size_t i = 0; i + 5 <= n && i < lim; i++)
		{
			if (buf[i] != '%') continue;
			if (p + i != s && ((p + i - s) % 512) == 0 && memcmp(&buf[i], "%PDF-", 5) == 0) return best;
			if (memcmp(&buf[i], "%%EOF", 5) != 0) continue;
			u64 at = p + i;
			u8 tail[64] = { 0 };
			u64 from = at >= s + 48 ? at - 48 : s;
			r.Get(from, tail, (size_t)(at - from));
			string t((char*)tail, (size_t)(at - from));
			size_t k = t.rfind("startxref");
			if (k == string::npos) continue;
			u64 xoff = strtoull(t.c_str() + k + 9, NULL, 10);
			if (xoff >= at - s) continue;
			u64 end = at + 5;
			u8 nl[2] = { 0, 0 };
			r.Get(end, nl, (size_t)min<u64>(2, r.Size() - end));
			if (nl[0] == '\r' && nl[1] == '\n')			end += 2;
			else if (nl[0] == '\n' || nl[0] == '\r')	end += 1;
			if (xoff == 0)
			{
				// 선형화(linearized) PDF 의 앞쪽 %%EOF: 후보로만 둔다
				if (best == 0) best = end - s;
				continue;
			}
			best = end - s;
			// 섹터의 남은 부분이 모두 0 이면 파일 끝으로 본다
			u64 secEnd = (end + 511) & ~(u64)511;
			bool zero = true;
			for (u64 q = end; q < secEnd && q < r.Size(); q++)
			{
				if (r.Byte(q) != 0) { zero = false; break; }
			}
			if (zero) return best;
		}
		if (best && p - s > best + ((u64)16 << 20)) break;
	}
	return best;
}

static u64 CarveZip(Reader& r, u64 s, string& ext)
{
	u64 p = s;
	int files = 0;
	u8 b[46];
	ext = "zip";
	for (int n = 0; n < 2000000 && p - s <= g_maxCarve; n++)
	{
		if (!r.Get(p, b, 4)) return 0;
		u32 sig = rd32(b);
		if (sig == 0x04034b50)
		{
			if (!r.Get(p, b, 30)) return 0;
			u16 flags = rd16(b + 6), nlen = rd16(b + 26), xlen = rd16(b + 28);
			u32 csize = rd32(b + 18);
			char nm[65] = { 0 };
			r.Get(p + 30, nm, min<size_t>(nlen, 64));
			string name(nm);
			if (name.rfind("word/", 0) == 0)							ext = "docx";
			else if (name.rfind("xl/", 0) == 0)							ext = "xlsx";
			else if (name.rfind("ppt/", 0) == 0)						ext = "pptx";
			else if (name.rfind("Contents/", 0) == 0)					ext = "hwpx";
			else if (name == "AndroidManifest.xml")						ext = "apk";
			else if (name == "META-INF/MANIFEST.MF" && ext == "zip")	ext = "jar";
			else if (name == "mimetype" && ext == "zip")
			{
				char mt[48] = { 0 };
				r.Get(p + 30 + nlen + xlen, mt, min<size_t>(csize, 47));
				string m(mt);
				if (m.find("epub") != string::npos)					ext = "epub";
				else if (m.find("hwp") != string::npos)				ext = "hwpx";
				else if (m.find("opendocument.text") != string::npos)	ext = "odt";
			}
			files++;
			u64 data = p + 30 + nlen + xlen;
			if (csize == 0xFFFFFFFF) return 0;							// ZIP64 는 지원하지 않음
			if ((flags & 8) && csize == 0)
			{
				// 크기가 뒤에 기록되는 형식: 다음 레코드 머리말을 찾는다
				vector<u8> buf((1 << 16) + 4);
				bool found = false;
				for (u64 q = data; !found && q - s <= g_maxCarve && q + 4 <= r.Size(); )
				{
					size_t m = (size_t)min<u64>(buf.size(), r.Size() - q);
					if (!r.Get(q, buf.data(), m)) return 0;
					size_t i = 0;
					for (; i + 4 <= m; i++)
					{
						if (buf[i] == 'P' && buf[i + 1] == 'K' &&
							((buf[i + 2] == 3 && buf[i + 3] == 4) || (buf[i + 2] == 1 && buf[i + 3] == 2)))
						{
							found = true;
							break;
						}
					}
					q += i;
					if (found) p = q;
					else if (m < 4 + 1) return 0;
				}
				if (!found) return 0;
			}
			else
			{
				p = data + csize;
			}
		}
		else if (sig == 0x02014b50)
		{
			if (!r.Get(p, b, 46) || files == 0) return 0;
			p += 46 + (u64)rd16(b + 28) + rd16(b + 30) + rd16(b + 32);
		}
		else if (sig == 0x06054b50)
		{
			if (!r.Get(p, b, 22) || files == 0) return 0;
			return p + 22 + rd16(b + 20) - s;
		}
		else
		{
			return 0;
		}
	}
	return 0;
}

static bool Contains(const vector<u8>& hay, const char* needle, size_t n)
{
	return search(hay.begin(), hay.end(), (const u8*)needle, (const u8*)needle + n) != hay.end();
}

// MS 복합 문서(doc/xls/ppt/hwp/msi): FAT 섹터에서 마지막으로 쓰인 섹터를 찾아 크기를 구한다
static u64 CarveOle(Reader& r, u64 s, string& ext)
{
	u8 h[512];
	if (!r.Get(s, h, 512)) return 0;
	u32 shift = rd16(h + 30);
	if (shift != 9 && shift != 12) return 0;
	u64 ss = (u64)1 << shift;
	u32 nfat = rd32(h + 44), per = (u32)(ss / 4);
	if (nfat == 0 || nfat > 100000) return 0;
	vector<u32> fatSecs;
	for (int i = 0; i < 109 && fatSecs.size() < nfat; i++)
	{
		u32 v = rd32(h + 76 + i * 4);
		if (v < 0xFFFFFFFA) fatSecs.push_back(v);
	}
	u32 dif = rd32(h + 68);
	vector<u8> sec((size_t)ss);
	for (int guard = 0; guard < 4096 && dif < 0xFFFFFFFA && fatSecs.size() < nfat; guard++)
	{
		if (!r.Get(s + ((u64)dif + 1) * ss, sec.data(), (size_t)ss)) return 0;
		for (u32 j = 0; j + 1 < per && fatSecs.size() < nfat; j++)
		{
			u32 v = rd32(&sec[j * 4]);
			if (v < 0xFFFFFFFA) fatSecs.push_back(v);
		}
		dif = rd32(&sec[(per - 1) * 4]);
	}
	if (fatSecs.empty()) return 0;
	u64 maxUsed = 0;
	for (size_t k = 0; k < fatSecs.size(); k++)
	{
		if (!r.Get(s + ((u64)fatSecs[k] + 1) * ss, sec.data(), (size_t)ss)) return 0;
		for (u32 j = 0; j < per; j++)
		{
			if (rd32(&sec[j * 4]) != 0xFFFFFFFF) maxUsed = (u64)k * per + j;
		}
	}
	u64 size = (maxUsed + 2) * ss;
	if (size < 3 * ss || size > g_maxCarve || s + size > r.Size()) return 0;

	vector<u8> body((size_t)min<u64>(size, 8 << 20));
	r.Get(s, body.data(), body.size());
	if (Contains(body, "HWP Document File", 17))					ext = "hwp";
	else if (Contains(body, "W\0o\0r\0d\0D\0o\0c\0u\0m\0e\0n\0t", 23))	ext = "doc";
	else if (Contains(body, "W\0o\0r\0k\0b\0o\0o\0k", 15))			ext = "xls";
	else if (Contains(body, "P\0o\0w\0e\0r\0P\0o\0i\0n\0t", 19))	ext = "ppt";
	else if (Contains(body, "_\0_\0s\0u\0b\0s\0t\0g", 15))			ext = "msg";
	else															ext = "ole";
	return size;
}

static u64 CarveMp4(Reader& r, u64 s, string& ext)
{
	static const char* known[] = { "ftyp", "moov", "mdat", "free", "skip", "wide", "uuid", "meta", "moof",
		"mfra", "sidx", "styp", "pnot", "udta", "emsg", "prft", "ssix", "pdin", NULL };
	u8 b[16];
	if (!r.Get(s, b, 12)) return 0;
	u32 first = be32(b);
	if (first < 12 || first > 4096) return 0;
	string brand((char*)b + 8, 4);
	if (brand == "qt  ")											ext = "mov";
	else if (brand.rfind("M4A", 0) == 0)							ext = "m4a";
	else if (brand == "heic" || brand == "heix" || brand == "mif1")	ext = "heic";
	else if (brand.rfind("3g", 0) == 0)								ext = "3gp";
	else															ext = "mp4";
	u64 p = s;
	bool body = false;
	for (int n = 0; n < 100000; n++)
	{
		if (!r.Get(p, b, 16)) break;
		bool ok = false;
		for (int k = 0; known[k]; k++) if (memcmp(b + 4, known[k], 4) == 0) ok = true;
		if (!ok) break;
		u64 sz = be32(b);
		if (sz == 1) sz = be64(b + 8);
		if (sz < 8 || p + sz > r.Size() || p + sz - s > g_maxCarve) break;
		if (memcmp(b + 4, "moov", 4) == 0 || memcmp(b + 4, "mdat", 4) == 0 || memcmp(b + 4, "meta", 4) == 0) body = true;
		p += sz;
	}
	return body ? p - s : 0;
}

static u64 CarvePe(Reader& r, u64 s, string& ext)
{
	u8 h[64], pe[24];
	if (!r.Get(s, h, 64)) return 0;
	u32 lfa = rd32(h + 0x3C);
	if (lfa < 0x40 || lfa > 0x1000 || !r.Get(s + lfa, pe, 24) || memcmp(pe, "PE\0\0", 4) != 0) return 0;
	u32 nsec = rd16(pe + 6), optSize = rd16(pe + 20);
	if (nsec == 0 || nsec > 96) return 0;
	ext = (rd16(pe + 22) & 0x2000) ? "dll" : "exe";
	u64 end = lfa + 24 + optSize + (u64)nsec * 40;
	for (u32 i = 0; i < nsec; i++)
	{
		u8 sh[40];
		if (!r.Get(s + lfa + 24 + optSize + (u64)i * 40, sh, 40)) return 0;
		u64 e = (u64)rd32(sh + 20) + rd32(sh + 16);
		if (rd32(sh + 16) && e > end) end = e;
	}
	// 인증서(서명) 테이블은 섹션 뒤에 붙는다
	u8 opt[2];
	if (optSize >= 2 && r.Get(s + lfa + 24, opt, 2))
	{
		u32 ddOff = rd16(opt) == 0x20B ? 112 : 96;
		u8 dd[8];
		if (optSize >= ddOff + 40 && r.Get(s + lfa + 24 + ddOff + 32, dd, 8))
		{
			u64 e = (u64)rd32(dd) + rd32(dd + 4);
			if (rd32(dd) && e > end && e < g_maxCarve) end = e;
		}
	}
	return (end > g_maxCarve || s + end > r.Size()) ? 0 : end;
}

// 섹터 시작 위치의 16바이트를 보고 형식을 판별한다. 찾으면 크기를 돌려준다.
static u64 TryCarve(Reader& r, u64 s, const u8* h, string& ext)
{
	u64 left = r.Size() - s;
	switch (h[0])
	{
	case 0xFF:
		if (h[1] == 0xD8 && h[2] == 0xFF && h[3] >= 0xC0) { ext = "jpg"; return CarveJpeg(r, s); }
		break;
	case 0x89:
		if (memcmp(h, "\x89PNG\r\n\x1a\n", 8) == 0) { ext = "png"; return CarvePng(r, s); }
		break;
	case 'G':
		if (memcmp(h, "GIF87a", 6) == 0 || memcmp(h, "GIF89a", 6) == 0) { ext = "gif"; return CarveGif(r, s); }
		break;
	case '%':
		if (memcmp(h, "%PDF-", 5) == 0 && isdigit(h[5])) { ext = "pdf"; return CarvePdf(r, s); }
		break;
	case 'P':
		if (h[1] == 'K' && h[2] == 3 && h[3] == 4) return CarveZip(r, s, ext);
		break;
	case 0xD0:
		if (memcmp(h, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0) return CarveOle(r, s, ext);
		break;
	case 'B':
		if (h[1] == 'M')
		{
			u8 b[18];
			if (!r.Get(s, b, 18)) return 0;
			u64 size = rd32(b + 2);
			u32 dib = rd32(b + 14);
			bool okDib = dib == 12 || dib == 40 || dib == 52 || dib == 56 || dib == 108 || dib == 124;
			if (rd32(b + 6) == 0 && okDib && size >= 26 && rd32(b + 10) < size && size <= left && size <= g_maxCarve)
			{
				ext = "bmp";
				return size;
			}
		}
		break;
	case 'R':
		if (memcmp(h, "RIFF", 4) == 0)
		{
			u64 size = (u64)rd32(h + 4) + 8;
			if (memcmp(h + 8, "WAVE", 4) == 0)		ext = "wav";
			else if (memcmp(h + 8, "AVI ", 4) == 0)	ext = "avi";
			else if (memcmp(h + 8, "WEBP", 4) == 0)	ext = "webp";
			else									return 0;
			return (size > 12 && size <= left && size <= g_maxCarve) ? size : 0;
		}
		break;
	case '7':
		if (memcmp(h, "7z\xBC\xAF\x27\x1C", 6) == 0)
		{
			u8 b[32];
			if (!r.Get(s, b, 32)) return 0;
			u64 size = 32 + rd64(b + 12) + rd64(b + 20);
			ext = "7z";
			return (rd64(b + 20) > 0 && size <= left && size <= g_maxCarve) ? size : 0;
		}
		break;
	case 'S':
		if (memcmp(h, "SQLite format 3\0", 16) == 0)
		{
			u8 b[32];
			if (!r.Get(s, b, 32)) return 0;
			u64 ps = be16(b + 16);
			if (ps == 1) ps = 65536;
			u64 size = ps * be32(b + 28);
			ext = "sqlite";
			return (ps >= 512 && (ps & (ps - 1)) == 0 && size > 0 && size <= left && size <= g_maxCarve) ? size : 0;
		}
		break;
	case 'M':
		if (h[1] == 'Z') return CarvePe(r, s, ext);
		break;
	default:
		break;
	}
	if (memcmp(h + 4, "ftyp", 4) == 0) return CarveMp4(r, s, ext);
	return 0;
}

static void Carve(Source& src, bool carveAll)
{
	Reader r(src);
	vector<u8> buf(4 << 20);
	u64 total = src.Size(), next = 0;
	int found = 0;
	for (u64 pos = 0; pos < total; pos += buf.size())
	{
		size_t n = (size_t)min<u64>(buf.size(), total - pos);
		if (next >= pos + n) continue;
		src.Read(pos, buf.data(), n);
		Progress((int)(pos * 100 / total), "carve " + to_string(found));
		for (size_t o = 0; o + 16 <= n; o += 512)
		{
			u64 at = pos + o;
			if (at < next) continue;
			const u8* h = &buf[o];
			// 빠른 걸러내기
			bool cand = false;
			switch (h[0])
			{
			case 0xFF: case 0x89: case 'G': case '%': case 'P': case 0xD0: case 'B': case 'R': case '7': case 'S': case 'M':
				cand = true;
				break;
			default:
				cand = h[4] == 'f' && h[5] == 't';
				break;
			}
			if (!cand) continue;
			if (g_recovered.count(at)) continue;		// 이미 온전히 복구한 파일은 다시 카빙하지 않는다
			if (!carveAll)
			{
				bool used = false;
				for (const AllocMap& m : g_allocs)
				{
					if (at >= m.start && at < m.end)
					{
						used = m.Allocated(at);
						break;
					}
				}
				if (used) continue;		// 현재 사용 중인(삭제되지 않은) 파일은 건너뛴다
			}
			string ext;
			u64 size = TryCarve(r, at, h, ext);
			if (size == 0 || size > total - at) continue;
			Item it;
			char nm[64];
			snprintf(nm, sizeof(nm), "carved_%012llx.%s", (unsigned long long)at, ext.c_str());
			it.method = "carve";
			it.name = nm;
			it.path = nm;
			it.size = size;
			it.offset = at;
			it.status = "carved";
			for (size_t i = 0; i < g_allocs.size(); i++)
			{
				if (at >= g_allocs[i].start && at < g_allocs[i].end) it.part = (int)i;
			}
			vector<Extent> e = { { at, size, false } };
			Emit(src, it, e, NULL);
			found++;
			next = (at + size + 511) & ~(u64)511;
		}
	}
}

// ───────────────────────── 명령 ─────────────────────────

static int CmdRecover(const string& srcPath, const string& outDir, bool carve, bool carveAll)
{
	Source src;
	if (!src.Open(srcPath))
	{
		fprintf(stderr, "ERROR cannot open source (administrator rights are needed for drives)\n");
		return 2;
	}
	g_outDir = outDir;
	error_code ec;
	for (const char* sub : { "files/fat", "files/exfat", "files/ntfs", "files/carve" })
		fs::create_directories(OutPath(sub), ec);

	Progress(0, "partitions");
	vector<Part> parts = FindPartitions(src);
	g_allocs.resize(parts.size());
	for (size_t i = 0; i < parts.size(); i++)
	{
		Part& p = parts[i];
		AllocMap& m = g_allocs[i];
		m.start = m.end = p.start;		// 기본값: 할당 정보 없음(범위가 비어 있음)
		Progress((int)(i * 100 / parts.size()), "filesystem " + p.fs);
		if (p.fs == "FAT")
		{
			FatVolume v(src, (int)i, p.start, p.size);
			if (v.Load())
			{
				p.fs = v.TypeName();
				v.Scan();
				v.BuildAlloc(m);
			}
		}
		else if (p.fs == "exFAT")
		{
			ExfatVolume v(src, (int)i, p.start, p.size);
			if (v.Load())
			{
				v.Scan();
				v.BuildAlloc(m);
			}
		}
		else if (p.fs == "NTFS")
		{
			NtfsVolume v(src, (int)i, p.start, p.size);
			if (v.Load())
			{
				v.Scan();
				v.BuildAlloc(m);
			}
		}
	}
	if (carve) Carve(src, carveAll);

	ofstream f(OutPath("manifest.json"), ios::binary);
	if (!f)
	{
		fprintf(stderr, "ERROR cannot write manifest\n");
		return 3;
	}
	f << "{\n\"source\":\"" << JsonEscape(srcPath) << "\",\n\"source_size\":" << src.Size()
		<< ",\n\"bad_bytes\":" << src.badBytes << ",\n\"list_only\":" << (g_listOnly ? "true" : "false") << ",\n\"partitions\":[";
	for (size_t i = 0; i < parts.size(); i++)
	{
		f << (i ? "," : "") << "\n{\"index\":" << i << ",\"start\":" << parts[i].start << ",\"size\":" << parts[i].size
			<< ",\"fs\":\"" << JsonEscape(parts[i].fs) << "\",\"scheme\":\"" << parts[i].scheme << "\"}";
	}
	f << "\n],\n\"items\":[";
	for (size_t i = 0; i < g_items.size(); i++)
	{
		const Item& it = g_items[i];
		string note = it.note;
		if (!note.empty() && note[0] == ' ') note = note.substr(1);
		f << (i ? "," : "") << "\n{\"id\":" << it.id << ",\"part\":" << it.part << ",\"method\":\"" << it.method
			<< "\",\"name\":\"" << JsonEscape(it.name) << "\",\"path\":\"" << JsonEscape(it.path)
			<< "\",\"size\":" << it.size << ",\"offset\":" << it.offset << ",\"status\":\"" << it.status
			<< "\",\"note\":\"" << JsonEscape(note) << "\",\"created\":\"" << it.created << "\",\"modified\":\"" << it.modified
			<< "\",\"accessed\":\"" << it.accessed << "\",\"changed\":\"" << it.changed
			<< "\",\"out\":\"" << JsonEscape(it.out) << "\"}";
	}
	f << "\n]\n}\n";
	Progress(100, "done " + to_string(g_items.size()));
	return 0;
}

// 드라이브 전체를 이미지 파일로 복사한다(원본 보존용)
static int CmdImage(const string& srcPath, const string& outFile)
{
	Source src;
	if (!src.Open(srcPath))
	{
		fprintf(stderr, "ERROR cannot open source (administrator rights are needed for drives)\n");
		return 2;
	}
	ofstream f(fs::u8path(outFile), ios::binary);
	if (!f)
	{
		fprintf(stderr, "ERROR cannot create image file\n");
		return 3;
	}
	vector<u8> buf(4 << 20);
	u64 total = src.Size();
	for (u64 pos = 0; pos < total; pos += buf.size())
	{
		size_t n = (size_t)min<u64>(buf.size(), total - pos);
		src.Read(pos, buf.data(), n);
		f.write((const char*)buf.data(), (streamsize)n);
		if (!f)
		{
			fprintf(stderr, "ERROR write failed (disk full?)\n");
			return 4;
		}
		Progress((int)(pos * 100 / total), "image");
	}
	Progress(100, "done bad_bytes=" + to_string(src.badBytes));
	return 0;
}

static int CmdDrives()
{
	printf("[");
#ifdef _WIN32
	bool first = true;
	DWORD mask = GetLogicalDrives();
	for (int i = 0; i < 26; i++)
	{
		if (!(mask & (1u << i))) continue;
		wchar_t root[4] = { (wchar_t)(L'A' + i), L':', L'\\', 0 };
		UINT t = GetDriveTypeW(root);
		if (t != DRIVE_REMOVABLE && t != DRIVE_FIXED) continue;
		wchar_t label[MAX_PATH + 1] = { 0 }, fsn[MAX_PATH + 1] = { 0 };
		GetVolumeInformationW(root, label, MAX_PATH, NULL, NULL, NULL, fsn, MAX_PATH);
		string dev = string("\\\\.\\") + (char)('A' + i) + ":";
		u64 size = 0;
		{
			Source s;
			if (s.Open(dev)) size = s.Size();
		}
		printf("%s\n{\"path\":\"%s\",\"letter\":\"%c:\",\"kind\":\"%s\",\"label\":\"%s\",\"fs\":\"%s\",\"size\":%llu}",
			first ? "" : ",", JsonEscape(dev).c_str(), 'A' + i, t == DRIVE_REMOVABLE ? "removable" : "fixed",
			JsonEscape(Narrow(label)).c_str(), JsonEscape(Narrow(fsn)).c_str(), (unsigned long long)size);
		first = false;
	}
	for (int i = 0; i < 16; i++)
	{
		string dev = "\\\\.\\PhysicalDrive" + to_string(i);
		Source s;
		if (!s.Open(dev)) continue;
		printf("%s\n{\"path\":\"%s\",\"letter\":\"\",\"kind\":\"physical\",\"label\":\"PhysicalDrive%d\",\"fs\":\"\",\"size\":%llu}",
			first ? "" : ",", JsonEscape(dev).c_str(), i, (unsigned long long)s.Size());
		first = false;
	}
#endif
	printf("\n]\n");
	return 0;
}

static int Run(const vector<string>& a)
{
	if (a.size() >= 2 && a[1] == "drives") return CmdDrives();
	if (a.size() >= 4 && a[1] == "image") return CmdImage(a[2], a[3]);
	if (a.size() >= 4 && a[1] == "recover")
	{
		bool carve = true, carveAll = false;
		for (size_t i = 4; i < a.size(); i++)
		{
			if (a[i] == "--no-carve")			carve = false;
			else if (a[i] == "--carve-all")		carveAll = true;
			else if (a[i] == "--list-only")		g_listOnly = true;
			else if (a[i] == "--max-carve-mb" && i + 1 < a.size())
				g_maxCarve = (u64)max(1, atoi(a[++i].c_str())) << 20;
		}
		return CmdRecover(a[2], a[3], carve, carveAll);
	}
	fprintf(stderr,
		"DeepTrace recovery engine\n"
		"  recover drives\n"
		"  recover image   <source> <image-file>\n"
		"  recover recover <source> <output-dir> [--no-carve] [--carve-all] [--list-only] [--max-carve-mb N]\n"
		"source: disk image file, or \\\\.\\E: / \\\\.\\PhysicalDrive1 (run as administrator)\n");
	return 1;
}

int main(int argc, char** argv)
{
	vector<string> args;
#ifdef _WIN32
	// 한글 경로가 깨지지 않도록 유니코드 명령줄을 직접 읽어 UTF-8 로 바꾼다
	(void)argc;
	(void)argv;
	int n = 0;
	LPWSTR* w = CommandLineToArgvW(GetCommandLineW(), &n);
	for (int i = 0; w && i < n; i++) args.push_back(Narrow(w[i]));
	if (w) LocalFree(w);
#else
	for (int i = 0; i < argc; i++) args.push_back(argv[i]);
#endif
	try
	{
		return Run(args);
	}
	catch (const exception& e)
	{
		fprintf(stderr, "ERROR %s\n", e.what());
		return 9;
	}
}
