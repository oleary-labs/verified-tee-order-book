#!/bin/sh
# Opens the devnet UI on GCP at http://localhost:27050, through IAP.
exec gcloud compute start-iap-tunnel edge-0 27050 --local-host-port=localhost:27050 \
  --project oleary-labs-vtob --zone us-central1-b
