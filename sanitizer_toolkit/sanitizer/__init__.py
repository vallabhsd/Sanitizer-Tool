"""Secure Data Sanitization Tool - modular package.

Module map (see docs/WORKFLOW.md):
    config              constants, flowchart step names, paths
    utils               helpers (hashing, PowerShell, admin check)
    logger              activity log file
    drive_detection     step 1  - ask Windows which disks exist
    identification      step 2  - decide what each disk is (USB / NVMe / HDD ...)
    method_checker      step 3  - which sanitization methods are possible
    safety              step 4  - protect the system, allow only test targets
    engine              step 6  - destructive operations (clean + zero-fill)
    verification        step 7  - read-back check
    volume_setup        step 8a - build a fresh volume so a certificate can live on the drive
    fresh_state         step 8b - confirm the drive looks like a brand-new device
    event_log           tamper-evident, hash-chained action log
    certificate         step 8c - build / render / save / verify the certificate
    job                 orchestrates steps 4-8 in order
    gui                 the window (flowchart + tables + progress)
"""
