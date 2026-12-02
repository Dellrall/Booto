/**
 * @file booto.h
 * @brief Core global types, error codes, and runtime context for Booto.
 */
#ifndef BOOTO_H
#define BOOTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "version.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Error codes returned across Booto subsystems.
 */
typedef enum {
    BOOTO_OK                    =  0,
    BOOTO_ERR_GENERIC           = -1,
    BOOTO_ERR_INVALID_ARG       = -2,
    BOOTO_ERR_OUT_OF_MEMORY     = -3,
    BOOTO_ERR_IO                = -4,
    BOOTO_ERR_MOUNT_FAILED      = -5,
    BOOTO_ERR_PERMISSION_DENIED = -6,
    BOOTO_ERR_NOT_FOUND         = -7,
    BOOTO_ERR_CORRUPT_DATA      = -8,
    BOOTO_ERR_LUKS_LOCKED       = -9,
    BOOTO_ERR_CANCELLED         = -10
} booto_error_t;

/** Finding severity, shared by every engine; the order matches rules_severity_level(). */
typedef enum {
    SEVERITY_INFO = 0,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL
} booto_severity_t;

/** "INFO".."CRITICAL"; out-of-range values map to "INFO". */
const char *booto_severity_str(booto_severity_t severity);

/**
 * @brief Runtime mode of operation.
 */
typedef enum {
    BOOTO_MODE_TUI,      /**< Interactive raw termios/ANSI dynamic window manager (Default) */
    BOOTO_MODE_CLI,      /**< Headless/scripted CLI scanner */
    BOOTO_MODE_DRY_RUN   /**< Print the planned scan and exit without touching any disk */
} booto_mode_t;

/**
 * @brief Global execution context & configuration.
 */
typedef struct {
    booto_mode_t mode;
    bool verbose;
    bool mock_drives;
    bool expert_firmware;      /**< Slow, root-only NVRAM scan and SPI flash dump (-x) */
    bool quarantine;           /**< Export flagged files to <persistence_dir>/quarantine (-q) */
    bool no_mouse;             /**< TUI: keyboard only, no mouse tracking (--no-mouse, BOOTO_NO_MOUSE=1) */
    bool start_expert;         /**< TUI: open in the Expert view (--expert) */
    char target_dev[128];      /**< Raw block device to scan (-t) */
    char target_rootfs[512];   /**< Already-available rootfs directory to inspect (-s) */
    char persistence_dir[512]; /**< Case report output directory (-p) */
    char baseline_out[512];    /**< Write the boot chain hash list here (--baseline) */
    char baseline_in[512];     /**< Compare the boot chain with this hash list (--compare) */
    char bodyfile_out[512];    /**< Write a TSK bodyfile of the scanned root here (--bodyfile) */
    char hashlist_out[512];    /**< Write SHA-256 of the root's executables here (--hashlist) */
    char volatility_in[512];   /**< Volatility 3 JSON output to add to the verdict (--volatility) */
    char acquire_out[512];     /**< Raw image of -t written here before the scan (--acquire) */
    char undelete_out[512];    /**< Deleted NTFS files of -t recovered into this folder (--undelete) */
    char case_id[64];          /**< Report name and case ID (--case-id); "" = CASE-<UTC time> */
    char examiner[64];         /**< --examiner; "" = $USER */
    char evidence_number[64];  /**< Exhibit or evidence tag on the report (--evidence-number) */
    char notes[256];           /**< Free text on the report (--notes) */
} booto_context_t;

/**
 * @brief Initialize the global context with safe defaults.
 * @param ctx Pointer to booto_context_t instance.
 */
void booto_context_init(booto_context_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* BOOTO_H */
