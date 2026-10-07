"""Real-client file-transfer experiments.

document parses the experiment; spec generates its files; compare runs every
trial, each through network/lab_server in isolated Linux namespaces with packet
capture; recorder writes the run directory and reporting.comparison presents
the verified repeated trials. Saved inputs, source, dependency versions and
workload hashes allow the setup to be recreated. types defines the upload
contract every adapter implements."""
