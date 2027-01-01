package io.github.runsecure.hkdfguard.platform.unix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import io.github.runsecure.hkdfguard.platform.unix.UnixFilesystem.Kind;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** P-9 (27 December 2026 review): which filesystems' owners and permissions can be relied on. */
class UnixFilesystemTest {
    private static final String MOUNTINFO = String.join("\n",
            "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
            "36 22 0:42 / /mnt/a rw,nosuid shared:9 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000",
            "37 22 0:43 / /mnt/b rw - fuse.csi driver rw,user_id=0,group_id=0,allow_other",
            "38 22 0:44 / /mnt/c rw - virtiofs share rw",
            "39 22 0:45 / /mnt/d rw - fuse.odd x rw,group_id=0",
            "40 22 0:46 / /mnt/e rw - fuse.odd x rw,user_id=many",
            "not a mount");

    private static UnixFilesystem linux(int magic) {
        return UnixFilesystem.fromLinux(magic, () -> {
            throw new AssertionError("asked who mounted it");
        });
    }

    // ext4, overlayfs (a container's own), tmpfs, and Docker Desktop's bind mounts, accepted on purpose.
    @ParameterizedTest
    @ValueSource(ints = {0xef53, 0x794c7630, 0x01021994, 0x6a656a63})
    void aLocalLinuxFilesystem_IsReliedOn(int magic) {
        assertSame(UnixFilesystem.LOCAL, linux(magic));
    }

    @Test
    void linuxNetworkFilesystems_AreRecognised() {
        var magics = List.of(0x6969, 0x517b, 0xff534d42, 0xfe534d42, 0x01021997, 0x00c36400, 0x5346414f, 0x6b414653, 0x73757245, 0x564c,
                0x0bd00bd0, 0x47504653, 0x786f4256, 0xbacbacbc, 0x7c7c6673, 0x19830326, 0x7461636f, 0x01161970, 0x20030528, 0xaad7aaea,
                0xbeefdead, 0x61636673, 0x013111a8);
        var names = List.of("nfs", "smb", "cifs", "smb2", "9p", "ceph", "afs", "afs", "coda", "ncp", "lustre", "gpfs", "vboxsf", "vmhgfs",
                "prl_fs", "beegfs", "ocfs2", "gfs2", "orangefs", "panfs", "snfs", "acfs", "ibrix");
        assertEquals(magics.size(), names.size());
        for (var i = 0; i < magics.size(); i++)
            assertEquals(new UnixFilesystem(Kind.NETWORK, names.get(i), null), linux(magics.get(i)));
    }

    @Test
    void fuse_CarriesWhoMountedIt() {
        assertEquals(new UnixFilesystem(Kind.USER_MOUNTED, "fuse", 1000L), UnixFilesystem.fromLinux(UnixFilesystem.FUSE_MAGIC, () -> 1000L));
    }

    // Then: no such device; virtiofs, which the host serves; no user; something that isn't one.
    @ParameterizedTest
    @CsvSource({"42,1000", "43,0", "1,", "44,", "45,", "46,"})
    void theFuseMountsUser_IsFoundByDevice(long minor, Long user) {
        assertEquals(user, UnixFilesystem.fuseMountUser(MOUNTINFO, 0, minor));
    }

    @Test
    void aMacOsFilesystem_IsReliedOn_OnlyWhenLocal_KeepingOwners_AndMountedByRoot() {
        var local = UnixFilesystem.MNT_LOCAL;
        assertSame(UnixFilesystem.LOCAL, UnixFilesystem.fromMacOs(local, "apfs", 0));
        assertEquals(new UnixFilesystem(Kind.NETWORK, "smbfs", null), UnixFilesystem.fromMacOs(0, "smbfs", 0));
        assertEquals(new UnixFilesystem(Kind.OWNERS_IGNORED, "exfat", null),
                UnixFilesystem.fromMacOs(local | UnixFilesystem.MNT_IGNORE_OWNERSHIP, "exfat", 0));
        assertEquals(new UnixFilesystem(Kind.USER_MOUNTED, "apfs", 501L), UnixFilesystem.fromMacOs(local, "apfs", 501));
    }
}
