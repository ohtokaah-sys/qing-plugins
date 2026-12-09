#!/bin/bash
# Auto-rollback for conclusion-anchor plugin deployment
# Triggered by at job — runs independently of gateway process
BACKUP=$(ls -t ${HERMES_PLUGIN_DIR:-$HOME/.hermes/plugins/conclusion-anchor}/__init__.py.bak.* 2>/dev/null | head -1)
if [ -n "$BACKUP" ]; then
    sudo cp "$BACKUP" ${HERMES_PLUGIN_DIR:-$HOME/.hermes/plugins/conclusion-anchor}/__init__.py
fi
sudo systemctl restart hermes-gateway
echo "[$(date)] Rollback: conclusion-anchor plugin restored from $BACKUP" >> ${HERMES_LOG_DIR:-$HOME/.hermes/logs}/rollback.log
