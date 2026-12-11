/* SPDX-License-Identifier: GPL-2.0-only */
#include <ntddk.h>
#include <gmssl/selftest.h>

/* PASSIVE_LEVEL entry point: Lifox and SM2 use the system CSPRNG.  No CRT,
 * file I/O, user-mode handles or private exports are present in this driver. */
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driver, _In_ PUNICODE_STRING registry_path)
{
	UNREFERENCED_PARAMETER(driver);
	UNREFERENCED_PARAMETER(registry_path);
	return gm7_selftest() == 1 ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}
