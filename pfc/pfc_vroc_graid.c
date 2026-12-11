// SPDX-License-Identifier: GPL-2.0-only
/*
 * VROC(TM) by Graid Technology Inc. Platform Verification Compatibility.
 *
 * Provides functions and structures to verify compatibility of requested
 * RAID layout by VROC Graid RAID firmware.
 *
 * Copyright (C) 2026 Graid Technology Inc.
 *	Author: Blazej Kucman <blazej.kucman@graidtech.com>
 *	Author: Mateusz Kusiak <mateusz.kusiak@graidtech.com>
 */

#include "../mdadm.h"
#include "../xmalloc.h"
#include "../drive_encryption.h"

#include "pfc.h"
#include "pfc_verifiers.h"

/* VROC Graid OROM and EFI variable definitions. */
#define VROC_GRAID_OROM_NVME_BASE_FILE_NAME "VrocCaps"
#define VROC_GRAID_OROM_SATA_BASE_FILE_NAME "VrocSataCaps"
#define SYS_EFIVARS_PATH "/sys/firmware/efi/efivars"
#define EFI_VAR_ATTRIBUTES_SIZE sizeof(__u32)
#define VROC_GRAID_PLATFORM_NAME_SIZE 81
#define VROC_GRAID_VER_SIGNATURE "$VROC"
#define VROC_GRAID_VER_SIGNATURE_SIZE 5
#define VROC_GRAID_CAPS_SIZE 119

#define NATIVE_METADATA_1_2_STR "1.2"

/* Maximum supported strip size in kB. */
#define MAX_SSS 65536

#define VROC_GRAID_PFC_OPTION "vroc_graid"

#define pr_err_vroc_graid(fmt, args...) \
	fprintf(stderr, "%s: [PFC_VERIFIER]: VROC Graid: " fmt, Name, ##args)

// EFI GUID definitions for VROC Graid.
#define EFI_GUID(a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
((struct efi_guid) \
{{(a) & 0xff, ((a) >> 8) & 0xff, ((a) >> 16) & 0xff, ((a) >> 24) & 0xff, \
(b) & 0xff, ((b) >> 8) & 0xff, \
(c) & 0xff, ((c) >> 8) & 0xff, \
(d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7) }})
/* GUID entry in 'UEFI' for VROC Graid */
#define GRAID_VROC_UEFI_EFIVAR_V_GUID \
	EFI_GUID(0x193dfefa, 0xa445, 0x4302, 0x99, 0xd8, 0xef, 0x3a, 0xad, 0x1a, 0x04, 0xc6)
#define GUID_STR_MAX	37

/* VrocCaps EFI payload. Its field order and size are ABI. */
#pragma pack(1)
struct vroc_graid_caps {
	__u8 signature[VROC_GRAID_VER_SIGNATURE_SIZE];
	__u8 struct_ver_major;
	__u8 struct_ver_minor;
	__u16 table_len;
	__u8 table_checksum;
	__u16 prn_major_ver;
	__u16 prn_minor_ver;
	__u16 prn_hot_fix;
	__u16 prn_build_num;
	__s8 controller_name[VROC_GRAID_PLATFORM_NAME_SIZE];
	__u8 max_drives_raid0;
	__u8 max_drives_raid1;
	__u8 max_drives_raid10;
	__u8 max_drives_raid5;
	__u8 max_drives_raid6;
	__u8 max_drives_raid50;
	__u8 max_drives_reserved;
	__u8 total_disk_supported;
	__u8 max_volumes_suported;
	struct {
		__u16 size_2kB : 1;
		__u16 size_4kB : 1;
		__u16 size_8kB : 1;
		__u16 size_16kB : 1;
		__u16 size_32kB : 1;
		__u16 size_64kB : 1;
		__u16 size_128kB : 1;
		__u16 size_256kB : 1;
		__u16 size_512kB : 1;
		__u16 size_1MB : 1;
		__u16 size_2MB : 1;
		__u16 size_4MB : 1;
		__u16 size_8MB : 1;
		__u16 size_16MB : 1;
		__u16 size_32MB : 1;
		__u16 size_64MB : 1;
	} supported_strip_sizes;
	__u8 sku_mode;
	struct {
		__u32 non_production : 1;
		__u32 led_loc : 1;
		__u32 rohi : 1;
		__u32 sed_enabled : 1;
		__u32 reserved : 28;
	} flags;
	struct {
		__u32 bitmap : 1;
		__u32 recovery : 1;
		__u32 reshape_active : 1;
		__u32 bad_blocks : 1;
		__u32 replacement : 1;
		__u32 reshape_backwards : 1;
		__u32 new_offset : 1;
		__u32 recovery_bitmap : 1;
		__u32 clustered : 1;
		__u32 journal : 1;
		__u32 ppl : 1;
		__u32 multiple_ppls : 1;
		__u32 raid0_layout : 1;
		__u32 reserved : 19;
	} linux_features;
};
#pragma pack()
static_assert(sizeof(struct vroc_graid_caps) == VROC_GRAID_CAPS_SIZE,
	      "Incorrect size of vroc_graid_caps");

/** SUPPORTED CONTROLLER TYPES */
enum vroc_graid_cntr_type_e {
	VROC_GRAID_CONTROLLER_NVME = 0,
	VROC_GRAID_CONTROLLER_SATA,
	VROC_GRAID_CONTROLLER_UNKNOWN,
};

static mapping_t vroc_graid_controller_types[] = {
	{ "NVMe",    VROC_GRAID_CONTROLLER_NVME },
	{ "SATA",    VROC_GRAID_CONTROLLER_SATA },
	{ "unknown", VROC_GRAID_CONTROLLER_UNKNOWN },
	{ NULL,      VROC_GRAID_CONTROLLER_UNKNOWN },
};

enum SHAPE_RAID_LEVEL {
	SHAPE_RAID_LEVEL_0 = 0,
	SHAPE_RAID_LEVEL_1 = 1,
	SHAPE_RAID_LEVEL_10 = 10,
	SHAPE_RAID_LEVEL_5 = 5,
	SHAPE_RAID_LEVEL_6 = 6,
	SHAPE_RAID_LEVEL_50 = 50,
};

char *get_vroc_graid_cntr_option_str(enum vroc_graid_cntr_type_e controller_type)
{
	return map_num(vroc_graid_controller_types, controller_type);
}

struct efi_guid {
	__u8 b[16];
};

static inline char *guid_str(char *buf, struct efi_guid guid)
{
	snprintf(buf, GUID_STR_MAX,
		 "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		 guid.b[3], guid.b[2], guid.b[1], guid.b[0],
		 guid.b[5], guid.b[4], guid.b[7], guid.b[6],
		 guid.b[8], guid.b[9], guid.b[10], guid.b[11],
		 guid.b[12], guid.b[13], guid.b[14], guid.b[15]);
	return buf;
}

/**
 * get_controller_type - Determine the type of RAID controller for a given device.
 *
 * @devname: Name of the device.
 * @detected_controller_type: Pointer to store the detected controller type.
 *
 * Returns: MDADM_STATUS_SUCCESS if the controller type was determined successfully,
 *	    MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
get_controller_type(const char *devname, enum vroc_graid_cntr_type_e *detected_controller_type)
{
	*detected_controller_type = VROC_GRAID_CONTROLLER_UNKNOWN;

	if (is_nvme_device(devname) == true)
		*detected_controller_type = VROC_GRAID_CONTROLLER_NVME;
	else if (is_sata_device(devname) == true)
		*detected_controller_type = VROC_GRAID_CONTROLLER_SATA;
	else
		return MDADM_STATUS_ERROR;

	return MDADM_STATUS_SUCCESS;
}

/**
 * get_max_drives_for_level - Get the maximum number of drives supported for a given RAID level.
 *
 * @caps: Pointer to the VROC Graid capabilities structure.
 * @level: RAID level to query.
 *
 * Returns: the maximum number of drives supported for the specified RAID level,
 *	    or -1 if the RAID level is not supported.
 */
static int get_max_drives_for_level(const struct vroc_graid_caps *caps, int level)
{
	switch (level) {
	case SHAPE_RAID_LEVEL_0:
		return caps->max_drives_raid0;
	case SHAPE_RAID_LEVEL_1:
		return caps->max_drives_raid1;
	case SHAPE_RAID_LEVEL_5:
		return caps->max_drives_raid5;
	case SHAPE_RAID_LEVEL_10:
		return caps->max_drives_raid10;
	case SHAPE_RAID_LEVEL_6:
		return caps->max_drives_raid6;
	case SHAPE_RAID_LEVEL_50:
		return caps->max_drives_raid50;
	default:
		return -1;
	}
}

/**
 * free_devlist - Free the list of MD devices.
 * @devlist: Pointer to the head of the device list.
 *
 * Frees all memory associated with the device list.
 */
static void free_devlist(struct mddev_dev *devlist)
{
	struct mddev_dev *dv, *next;

	for (dv = devlist; dv; dv = next) {
		next = dv->next;
		free(dv->devname);
		free(dv);
	}
}

/**
 * verify_mixed_controllers - Verify that all devices in the RAID array are controlled,
 *			      by the same type of controller supported by VROC Graid.
 *
 * @devlist: List of devices in the RAID array.
 * @detected_controller_type: Output parameter to store the detected controller type.
 *
 * Returns: MDADM_STATUS_SUCCESS if all devices have the same controller type,
 *	    MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
verify_mixed_controllers(struct mddev_dev *devlist,
			 enum vroc_graid_cntr_type_e *detected_cntrl)
{
	enum vroc_graid_cntr_type_e expected_controller_type = VROC_GRAID_CONTROLLER_UNKNOWN;
	enum vroc_graid_cntr_type_e controller_type = VROC_GRAID_CONTROLLER_UNKNOWN;
	struct mddev_dev *dv;
	bool first = true;

	if (!devlist)
		return MDADM_STATUS_ERROR;

	for (dv = devlist; dv; dv = dv->next) {
		if (is_nvme_device(dv->devname) != 0)
			controller_type = VROC_GRAID_CONTROLLER_NVME;
		else if (is_sata_device(dv->devname) != 0)
			controller_type = VROC_GRAID_CONTROLLER_SATA;
		if (first) {
			expected_controller_type = controller_type;
			first = false;
		} else if (controller_type != expected_controller_type) {
			pr_err_vroc_graid("mixed controller types detected: %d and %d\n",
				   expected_controller_type, controller_type);
			return MDADM_STATUS_ERROR;
		}
		controller_type = VROC_GRAID_CONTROLLER_UNKNOWN;
	}

	*detected_cntrl = expected_controller_type;
	return MDADM_STATUS_SUCCESS;
}

/**
 * read_md_raid_params - Read RAID parameters from the specified MD device.
 *			 Only supports native 1.x superblocks.
 *
 * @md_device: Path to the MD device (e.g., /dev/md0).
 * @params: Pointer to the structure where RAID parameters will be stored.
 *
 * Returns: MDADM_STATUS_SUCCESS on success, MDADM_STATUS_ERROR on failure.
 */
static mdadm_status_t read_md_raid_params(const char *md_device, struct pfc_raid_params *params)
{
	mdadm_status_t status = MDADM_STATUS_SUCCESS;
	struct mddev_dev *devlist_tail = NULL;
	struct mdp_superblock_1 *mdp_super1;
	struct mddev_dev *devlist = NULL;
	struct supertype *st = NULL;
	struct mdinfo *sra;
	struct mdinfo *d;
	int mdfd = -1;
	int dfd = -1;
	size_t len;
	char *sep;

	assert(md_device);
	assert(params && params->shape && params->homehost);

	mdfd = open(md_device, O_RDONLY);
	if (!is_fd_valid(mdfd))
		return MDADM_STATUS_ERROR;

	sra = sysfs_read(mdfd, NULL, GET_DEVS);
	if (!sra || sra->devs == NULL) {
		pr_err_vroc_graid("Cannot load sysfs for %s\n", fd2kname(mdfd));
		status = MDADM_STATUS_ERROR;
		goto out;
	}

	dfd = open_dev_by_devid(makedev(sra->devs->disk.major,
					sra->devs->disk.minor), O_RDONLY);
	if (!is_fd_valid(dfd)) {
		pr_err_vroc_graid("Cannot open a member device\n");
		status = MDADM_STATUS_ERROR;
		goto out;
	}
	st = guess_super(dfd);
	if (!st || !st->ss) {
		pr_err_vroc_graid("Cannot guess member superblock\n");
		status = MDADM_STATUS_ERROR;
		goto out;
	}

	 /* ... guess_super frees the sb, so load it again */
	if (st->ss->load_super(st, dfd, NULL)) {
		pr_err_vroc_graid("Cannot load member superblock\n");
		status = MDADM_STATUS_ERROR;
		goto out;
	}

	// only native 1.x supported
	if (st->ss != &super1) {
		pr_err_vroc_graid("Unsupported member superblock version\n");
		status = MDADM_STATUS_ERROR;
		goto out;
	}

	mdp_super1 = st->sb;

	sep = memchr(mdp_super1->set_name, ':', sizeof(mdp_super1->set_name));
	if (sep) {
		len = sep - (char *)mdp_super1->set_name;

		memcpy(params->homehost, mdp_super1->set_name, len);
		params->homehost[len] = '\0';
	} else {
		params->homehost[0] = '\0';
	}

	params->shape->level = __le32_to_cpu(mdp_super1->level);
	params->shape->raiddisks = __le32_to_cpu(mdp_super1->raid_disks);
	params->shape->chunk = __le32_to_cpu(mdp_super1->chunksize) / 2;
	params->shape->btype = (__le32_to_cpu(mdp_super1->feature_map) & MD_FEATURE_BITMAP_OFFSET)
				? BitmapInternal : BitmapNone;
	params->feature_map = __le32_to_cpu(mdp_super1->feature_map);
	params->metadata_version = st->minor_version;

	for (d = sra->devs; d; d = d->next) {
		char *dpath;
		struct mddev_dev *dv;

		// Skip journal disks; count them in shape->journaldisks.
		if (d->disk.state & (1 << MD_DISK_JOURNAL)) {
			params->shape->journaldisks++;
			continue;
		}

		dpath = map_dev(d->disk.major, d->disk.minor, 0);
		if (!dpath)
			continue;

		dv = xcalloc(1, sizeof(*dv));
		dv->devname = xstrdup(dpath);

		if (!devlist)
			devlist = dv;
		else
			devlist_tail->next = dv;
		devlist_tail = dv;
	}
	params->devlist = devlist;

out:
	if (st) {
		st->ss->free_super(st);
		free(st);
	}

	sysfs_free(sra);
	close_fd(&mdfd);
	close_fd(&dfd);

	return status;
}

/**
 * read_vroc_graid_orom - Read the VROC Graid OROM file and save capabilities table into a buffer.
 *
 * @buffer: Pointer to the buffer to store the capabilities table data.
 * @buf_size: Size of the buffer.
 *
 * Returns: MDADM_STATUS_SUCCESS if the OROM file was read successfully,
 *	    MDADM_STATUS_ERROR otherwise.
 */
static
mdadm_status_t read_vroc_graid_orom(void *buffer, ssize_t buf_size, const char *orom_file_base_name)
{
	ssize_t expected_size = buf_size + EFI_VAR_ATTRIBUTES_SIZE;
	char buf[GUID_STR_MAX];
	char path[PATH_MAX];
	struct stat st;
	ssize_t n;
	int fd;

	snprintf(path, PATH_MAX, "%s/%s-%s", SYS_EFIVARS_PATH,
		 orom_file_base_name,
		 guid_str(buf, GRAID_VROC_UEFI_EFIVAR_V_GUID));

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return MDADM_STATUS_ERROR;

	if (fstat(fd, &st) < 0 || st.st_size != expected_size) {
		close_fd(&fd);
		return MDADM_STATUS_ERROR;
	}

	/* Skip EFI variable attributes. */
	n = read(fd, buffer, EFI_VAR_ATTRIBUTES_SIZE);
	if (n < 0) {
		close_fd(&fd);
		return MDADM_STATUS_ERROR;
	}

	/* read the variable data */
	n = read(fd, buffer, buf_size);
	close_fd(&fd);

	/* Verify that the read size matches the expected buffer size. */
	if (n != buf_size)
		return MDADM_STATUS_ERROR;

	return MDADM_STATUS_SUCCESS;
}

/**
 * read_orom - Read the appropriate VROC Graid OROM file based on the controller type.
 *
 * @vroc_caps_buf: Pointer to the buffer to store the OROM data.
 * @controller_type: Type of the RAID controller.
 *
 * Returns: MDADM_STATUS_SUCCESS if the OROM file was read successfully and has a valid signature,
 *	    MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
read_orom(struct vroc_graid_caps *vroc_caps_buf, enum vroc_graid_cntr_type_e controller_type)
{
	char *orom_file = NULL;

	switch (controller_type) {
	case VROC_GRAID_CONTROLLER_NVME:
			orom_file = VROC_GRAID_OROM_NVME_BASE_FILE_NAME;
		break;
	case VROC_GRAID_CONTROLLER_SATA:
		orom_file = VROC_GRAID_OROM_SATA_BASE_FILE_NAME;
		break;
	case VROC_GRAID_CONTROLLER_UNKNOWN:
	default:
		pr_err_vroc_graid("unknown controller type %d\n", controller_type);
		return MDADM_STATUS_ERROR;
	}

	if (read_vroc_graid_orom(vroc_caps_buf, VROC_GRAID_CAPS_SIZE, orom_file)
				 == MDADM_STATUS_SUCCESS) {
		if (memcmp(vroc_caps_buf->signature, VROC_GRAID_VER_SIGNATURE,
			   VROC_GRAID_VER_SIGNATURE_SIZE) == 0)
			return MDADM_STATUS_SUCCESS;
		pr_err_vroc_graid("invalid OROM signature.\n");
	}

	return MDADM_STATUS_ERROR;
}

/**
 * check_vroc_graid_support - Check if the VROC Graid controller is supported on this platform.
 *
 * @controller_type: The type of controller to check.
 *
 * Returns: MDADM_STATUS_SUCCESS if the controller is supported, MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t check_vroc_graid_support(enum vroc_graid_cntr_type_e controller_type)
{
	char orom_file[PATH_MAX];
	char buf[GUID_STR_MAX];
	char *orom_base_file;

	switch (controller_type) {
	case VROC_GRAID_CONTROLLER_NVME:
		orom_base_file = VROC_GRAID_OROM_NVME_BASE_FILE_NAME;
		break;
	case VROC_GRAID_CONTROLLER_SATA:
		orom_base_file = VROC_GRAID_OROM_SATA_BASE_FILE_NAME;
		break;
	default:
		pr_err_vroc_graid("Unrecognized controller type: %s\n",
				   get_vroc_graid_cntr_option_str(controller_type));
		return MDADM_STATUS_ERROR;
	}

	snprintf(orom_file, PATH_MAX, "%s/%s-%s", SYS_EFIVARS_PATH, orom_base_file,
		 guid_str(buf, GRAID_VROC_UEFI_EFIVAR_V_GUID));
	if (!is_file(orom_file))
		return MDADM_STATUS_ERROR;

	return MDADM_STATUS_SUCCESS;
}

/**
 * verify_features - Verify the features Native metadata bitmask against the VROC Graid
 *		     capabilities table.
 *
 * @vroc_caps_table: The capabilities table containing supported features.
 * @sb_features: The feature set of the RAID array.
 *
 * Returns: MDADM_STATUS_SUCCESS if all features are supported, MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
verify_features(const struct vroc_graid_caps *vroc_caps_table, __u32 sb_features)
{
	__u32 unsupported;
	__u32 lf;

	memcpy(&lf, &vroc_caps_table->linux_features, sizeof(lf));

	unsupported = sb_features & ~lf;
	if (unsupported != 0)
		return MDADM_STATUS_ERROR;

	return MDADM_STATUS_SUCCESS;
}

/**
 * verify_metadata_version - Verify the metadata version of the RAID parameters is supported.
 *			     Only native metadata version 1.2 is supported.
 *
 * @params: The RAID boot parameters to be verified.
 *
 * Returns: MDADM_STATUS_SUCCESS if the metadata version is supported, MDADM_STATUS_ERROR otherwise.
 */
mdadm_status_t verify_metadata_version(const struct pfc_raid_params *params)
{
	const char *error_msg = "Only native metadata version 1.2 is supported\n";

	if (!params)
		return MDADM_STATUS_ERROR;

	/* metadata string might be not specified, in which case we rely only on metadata_version */
	if (params->metadata_str != NULL && strlen(params->metadata_str) > 0) {
		if (strncmp(params->metadata_str, NATIVE_METADATA_1_2_STR,
			    sizeof(NATIVE_METADATA_1_2_STR)) != 0) {
			pr_err_vroc_graid("%s", error_msg);
			return MDADM_STATUS_ERROR;
		}
	}

	if (params->metadata_version != 2) {
		pr_err_vroc_graid("%s", error_msg);
		return MDADM_STATUS_ERROR;
	}

	return MDADM_STATUS_SUCCESS;
}

/**
 * verify_block_size - Verify if drives block size is supported.
 *		       @devlist contains only one type of block size.
 *
 * @devlist: The list of devices in the RAID array.
 * Returns: MDADM_STATUS_SUCCESS if all devices have the same(e.g 512) supported block size,
 *	    MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t verify_block_size(struct mddev_dev *devlist)
{
	const uint supported_block_size = 512;
	uint sector_size;
	struct stat st;
	int fd;

	if (devlist == NULL)
		return MDADM_STATUS_ERROR;

	fd = open(devlist->devname, O_RDONLY);
	if (fd < 0)
		return MDADM_STATUS_ERROR;

	if (fstat(fd, &st) < 0 || !S_ISBLK(st.st_mode)) {
		close_fd(&fd);
		return MDADM_STATUS_ERROR;
	}

	if (get_dev_sector_size(fd, NULL, &sector_size) <= 0) {
		close_fd(&fd);
		return MDADM_STATUS_ERROR;
	}
	close_fd(&fd);

	if (sector_size != supported_block_size) {
		pr_err_vroc_graid("Unsupported drive block size: %u\n", sector_size);
		return MDADM_STATUS_ERROR;
	}

	return MDADM_STATUS_SUCCESS;
}

/**
 * verify_level - Verify if the RAID level is supported by the VROC Graid.
 *
 * @vroc_caps_table: Pointer to the VROC Graid capabilities table.
 * @level: RAID level to verify.
 *
 * Returns: MDADM_STATUS_SUCCESS if the RAID level is supported, MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t verify_level(const struct vroc_graid_caps *vroc_caps_table,
				   int level)
{
	if (get_max_drives_for_level(vroc_caps_table, level) > 0)
		return MDADM_STATUS_SUCCESS;

	return MDADM_STATUS_ERROR;
}

/**
 * verify_max_drives_in_volume - Verify if the number of drives in the RAID volume does not exceed
 *				 the maximum supported by the VROC Graid.
 *
 * @vroc_caps_table: Pointer to the VROC Graid capabilities table.
 * @shape: Pointer to the RAID shape structure.
 *
 * Returns: MDADM_STATUS_SUCCESS if the number of drives is within the supported limit,
 * MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
verify_max_drives_in_volume(const struct vroc_graid_caps *vroc_caps_table, struct shape *shape)
{
	int max_drives = get_max_drives_for_level(vroc_caps_table, shape->level);

	if (max_drives >= 0 && shape->raiddisks <= max_drives)
		return MDADM_STATUS_SUCCESS;

	return MDADM_STATUS_ERROR;
}

/**
 * verify_bitmap - If bitmap are present, verify if the bitmap feature is supported by VROC Graid.
 *
 * @vroc_caps_table: Pointer to the VROC Graid capabilities table.
 * @shape: Pointer to the RAID shape structure.
 *
 * Returns: MDADM_STATUS_SUCCESS if supported, MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
verify_bitmap(const struct vroc_graid_caps *vroc_caps_table, const struct shape *shape)
{
	if (shape->btype != BitmapNone && shape->btype != BitmapUnknown)
		return vroc_caps_table->linux_features.bitmap ?
						MDADM_STATUS_SUCCESS : MDADM_STATUS_ERROR;

	return MDADM_STATUS_SUCCESS;
}

/**
 * verify_journal - If journal disks are present, verify if the journal feature is supported
 *		    by VROC Graid.
 *
 * @vroc_caps_table: Pointer to the VROC Graid capabilities table.
 * @shape: Pointer to the RAID shape structure.
 *
 * Returns: MDADM_STATUS_SUCCESS if supported, MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
verify_journal(const struct vroc_graid_caps *vroc_caps_table, const struct shape *shape)
{
	if (shape->journaldisks > 0)
		return vroc_caps_table->linux_features.journal ?
						MDADM_STATUS_SUCCESS : MDADM_STATUS_ERROR;

	return MDADM_STATUS_SUCCESS;
}

/**
 * verify_strip_size - Verify if the strip size (chunk size) is supported by the VROC Graid.
 *
 * @vroc_caps_table: Pointer to the VROC Graid capabilities table.
 * @shape: Pointer to the RAID shape structure.
 *
 * Returns: MDADM_STATUS_SUCCESS if supported, MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
verify_strip_size(const struct vroc_graid_caps *vroc_caps_table, struct shape *shape)
{
	__u16 sss_bit;
	__u16 sss;

	if (!vroc_caps_table)
		return MDADM_STATUS_ERROR;

	// RAID1 not support chunk size
	if (shape->level == SHAPE_RAID_LEVEL_1)
		return MDADM_STATUS_SUCCESS;

	/* chunk must be a power-of-2 multiple of 2kB, max 64MB (65536 kB) */
	if (shape->chunk < 2 || shape->chunk > MAX_SSS || (shape->chunk & (shape->chunk - 1)))
		return MDADM_STATUS_ERROR;

	/* SSS bit mask: 2kB→bit0(0x0001), 4kB→bit1(0x0002), 8kB→bit2(0x0004)... */
	sss_bit = (__u16)(shape->chunk >> 1);

	memcpy(&sss, &vroc_caps_table->supported_strip_sizes, sizeof(sss));
	if (sss & sss_bit)
		return MDADM_STATUS_SUCCESS;

	return MDADM_STATUS_ERROR;
}

/**
 * verify_encryption - Verify the encryption status of all devices in the RAID array.
 *		       The function expects the same controller to be guaranteed as input.
 *
 * @devlist: The list of devices in the RAID array.
 * @controller_type: The type of controller managing the devices.
 *
 * Returns: MDADM_STATUS_SUCCESS if all devices have a consistent encryption status and
 *	   are not locked, MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
verify_encryption(struct mddev_dev *devlist, enum vroc_graid_cntr_type_e controller_type)
{
	enum encryption_status encryption_status = ENC_STATUS_UNENCRYPTED;
	struct encryption_information encryption_info;
	bool encryption_status_set = false;
	struct mddev_dev *dv;
	int dfd = -1;

	mdadm_status_t (*get_drive_encryption)(int, struct encryption_information *, int) = NULL;

	if (controller_type == VROC_GRAID_CONTROLLER_NVME)
		get_drive_encryption = get_nvme_opal_encryption_information;
	else if (controller_type == VROC_GRAID_CONTROLLER_SATA)
		get_drive_encryption = get_ata_encryption_information;
	else {
		pr_err_vroc_graid("[Encryption] unsupported controller type %d\n", controller_type);
		return MDADM_STATUS_ERROR;
	}

	for (dv = devlist; dv; dv = dv->next) {
		dfd = open(dv->devname, O_RDONLY);
		if (dfd < 0) {
			pr_err("cannot open %s: %s\n", dv->devname, strerror(errno));
			return MDADM_STATUS_ERROR;
		}

		if (get_drive_encryption(dfd, &encryption_info, 1) == MDADM_STATUS_SUCCESS) {
			if (encryption_info.status == ENC_STATUS_LOCKED) {
				pr_err_vroc_graid("[Encryption] Device %s is locked\n",
						   dv->devname);
				close_fd(&dfd);
				return MDADM_STATUS_ERROR;
			}

			if (!encryption_status_set) {
				encryption_status = encryption_info.status;
				encryption_status_set = true;
			} else if (encryption_status != encryption_info.status) {
				pr_err_vroc_graid("[Encryption] Mixed encryption status detected\n");
				close_fd(&dfd);
				return MDADM_STATUS_ERROR;
			}
		} else {
			pr_err_vroc_graid("[Encryption] failed to get encryption information for \
					    %s\n", dv->devname);
			close_fd(&dfd);
			return MDADM_STATUS_ERROR;
		}
		close_fd(&dfd);
	}

	return MDADM_STATUS_SUCCESS;
}


/**
 * verify_capabilities_params - Verify the VROC Graid capabilities parameters against
 *				the provided RAID parameters.
 *
 * @vroc_caps_table: The VROC Graid capabilities table containing supported features and
 *		     limitations.
 * @raid_params: The RAID boot parameters to be verified.
 *
 * Returns: MDADM_STATUS_SUCCESS if all OROM checks pass, MDADM_STATUS_ERROR otherwise.
 */
static mdadm_status_t
verify_capabilities_params(const struct vroc_graid_caps *vroc_caps_table,
			  const struct pfc_raid_params *raid_params)
{
	mdadm_status_t result = MDADM_STATUS_SUCCESS;

	if (verify_level(vroc_caps_table, raid_params->shape->level) != MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("RAID level %d not supported\n", raid_params->shape->level);
		result = result || MDADM_STATUS_ERROR;
	}

	if (verify_max_drives_in_volume(vroc_caps_table, raid_params->shape) !=
	     MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("too many drives %d for RAID level %d\n",
			   raid_params->shape->raiddisks, raid_params->shape->level);
		result = result || MDADM_STATUS_ERROR;
	}

	if (verify_bitmap(vroc_caps_table, raid_params->shape) != MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("requested bitmap not supported\n");
		result = result || MDADM_STATUS_ERROR;
	}

	if (verify_journal(vroc_caps_table, raid_params->shape) != MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("journal not supported\n");
		result = result || MDADM_STATUS_ERROR;
	}

	if (verify_strip_size(vroc_caps_table, raid_params->shape) != MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("%uK strip size not supported\n", raid_params->shape->chunk);
		result = result || MDADM_STATUS_ERROR;
	}

	/* In case of Create operation features will be 0x0. */
	if (verify_features(vroc_caps_table, raid_params->feature_map) != MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("feature set not supported\n");
		result = result || MDADM_STATUS_ERROR;
	}

	return result;
}

mdadm_status_t pfc_vroc_graid_verify_raid_shape(const struct pfc_raid_params *params)
{
	enum vroc_graid_cntr_type_e controller_type = VROC_GRAID_CONTROLLER_UNKNOWN;
	const char *homehost = VROC_GRAID_PFC_OPTION;
	struct vroc_graid_caps vroc_caps_table;
	uint homehost_len = strlen(homehost);

	if (!params || !params->shape || !params->devlist) {
		pr_err_vroc_graid("Invalid input RAID parameters\n");
		return MDADM_STATUS_ERROR;
	}

	if (verify_metadata_version(params) != MDADM_STATUS_SUCCESS)
		return MDADM_STATUS_ERROR;

	/* Same controller is enforced by native drive policy, determine based on first device. */
	if (get_controller_type(params->devlist->devname, &controller_type) !=
	    MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("failed to get controller type for device %s\n",
				   params->devlist->devname);
		return MDADM_STATUS_ERROR;
	}

	if (check_vroc_graid_support(controller_type) != MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("%s controller not supported\n",
				   get_vroc_graid_cntr_option_str(controller_type));
		return MDADM_STATUS_ERROR;
	}

	if (strlen(params->homehost) != homehost_len ||
	    strncmp(params->homehost, homehost, homehost_len) != 0) {
		pr_err_vroc_graid("homehost does not match 'vroc_graid'\n");
		return MDADM_STATUS_ERROR;
	}

	/**
	 * It is enough to check the block size of the first drive, devlist contains same
	 * block size drives.
	 */
	if (verify_block_size(params->devlist) != MDADM_STATUS_SUCCESS)
		return MDADM_STATUS_ERROR;

	if (read_orom(&vroc_caps_table, controller_type) != MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("failed to read capabilities table from OROM\n");
		return MDADM_STATUS_ERROR;
	}

	return verify_capabilities_params(&vroc_caps_table, params);
}

mdadm_status_t
pfc_vroc_graid_verify_featureset(struct supertype *st, struct mddev_dev *devlist)
{
	enum vroc_graid_cntr_type_e controller_type = VROC_GRAID_CONTROLLER_UNKNOWN;
	struct vroc_graid_caps vroc_caps_table;
	struct mdp_superblock_1 *mdp_super1;

	if (!st || !st->ss || !st->sb)
		return MDADM_STATUS_ERROR;

	if (st->ss != &super1)
		return MDADM_STATUS_ERROR;

	/* Same controller is enforced by native drive policy, determine based on first device. */
	if (get_controller_type(devlist->devname, &controller_type) != MDADM_STATUS_SUCCESS)
		return MDADM_STATUS_ERROR;

	if (read_orom(&vroc_caps_table, controller_type) != MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("failed to read capabilities table from OROM\n");
		return MDADM_STATUS_ERROR;
	}

	mdp_super1 = (struct mdp_superblock_1 *)st->sb;
	if (verify_features(&vroc_caps_table, __le32_to_cpu(mdp_super1->feature_map)) !=
	    MDADM_STATUS_SUCCESS) {
		pr_err_vroc_graid("superblock requests features not supported\n");
		return MDADM_STATUS_ERROR;
	}

	return MDADM_STATUS_SUCCESS;
}

mdadm_status_t pfc_vroc_graid_verify_md_device(const char *md_device)

{
	enum vroc_graid_cntr_type_e controller_type = VROC_GRAID_CONTROLLER_UNKNOWN;
	mdadm_status_t status = MDADM_STATUS_SUCCESS;
	struct shape raid_shape = {0};
	char homehost[MD_NAME_MAX];

	struct pfc_raid_params params = {
		.shape = &raid_shape,
		.homehost = homehost,
	};

	if (!md_device)
		return MDADM_STATUS_ERROR;

	if (read_md_raid_params(md_device, &params) != MDADM_STATUS_SUCCESS) {
		free_devlist(params.devlist);
		pr_err_vroc_graid("failed to read RAID parameters from MD device: %s\n", md_device);

		return MDADM_STATUS_ERROR;
	}

	if (verify_mixed_controllers(params.devlist,  &controller_type) != MDADM_STATUS_SUCCESS)
		status = MDADM_STATUS_ERROR;

	if (verify_encryption(params.devlist, controller_type) != MDADM_STATUS_SUCCESS)
		status = MDADM_STATUS_ERROR;

	status = status || pfc_vroc_graid_verify_raid_shape(&params);

	free_devlist(params.devlist);

	return status;
}
