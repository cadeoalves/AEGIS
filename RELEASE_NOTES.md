# AEGIS AI Firewall `v0.9.2-rc.11` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## What's Changed in `v0.9.2-rc.11`
- **Clean Module Isolation:** Clicking Debian Packages, Security Updates, CVE Intelligence, Kernel Management, Repositories, or Update History in the sidebar now displays only that specific module without repeating the AEGIS AGP Update header/console/tabs.
- **Standalone HAProxy Load Balancer:** Moved HAProxy L4/L7 out of the Services Catalog into its own dedicated module (`Services → Load Balancer (HAProxy)`) with package install/remove and service controls.
