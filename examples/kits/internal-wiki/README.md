# internal-wiki

An example HackerPot deception kit: a fake internal wiki whose runbook hands out a jump-host
password and a backup access key (both honeytokens), and the jump host's SSH and Telnet
banners, message of the day and a few files for the fake shell.

It is signed with a throwaway test key; `../test-signer.pub.pem` is its public half and the
private half was not kept. To use it, copy the directory, change what you like, and sign it with
your own key:

    hackerpot kits validate . --signer signer.pub.pem
    hackerpot kits sign . --key signer.pem
    hackerpot kits install . --activate
