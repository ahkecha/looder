#ifndef LOODER_TYPES_H
#define LOODER_TYPES_H

typedef unsigned char       u8;
typedef unsigned short      u16;
typedef unsigned int        u32;
typedef unsigned long long  u64;
typedef int                 i32;
typedef long long           i64;
typedef unsigned long long  uptr;
typedef unsigned long long  usize;

typedef void *ptr;

typedef i32  NTSTATUS;
typedef u32  DWORD;
typedef u32  ULONG;
typedef u32  SIZE_T;
typedef u16  WORD;
typedef int  BOOL;
typedef u64  ULONG64;
typedef u64  UINT_PTR;
typedef u64  ULONG_PTR;

#define MY_TRUE  1
#define MY_FALSE 0
#define NT_SUCCESS(x) (((NTSTATUS)(x)) >= 0)

#endif /* LOODER_TYPES_H */
