package io.github.runsecure.hkdfguard.securefile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.platform.windows.WindowsSecurity;
import io.github.runsecure.hkdfguard.platform.windows.WindowsSecurity.Ace;
import io.github.runsecure.hkdfguard.platform.windows.WindowsSecurity.SecurityDescriptorInfo;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * P-11 (27 December 2026 review): the Windows rules for a folder to write into. The policy runs on every
 * platform against folders described here; the last test runs it on real ones.
 */
class WindowsFolderChecksTest {
    private static final String SYSTEM = "S-1-5-18";
    private static final String ADMINISTRATORS = "S-1-5-32-544";
    private static final String TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private static final String OWNER_RIGHTS = "S-1-3-4";
    private static final String AUTHENTICATED_USERS = "S-1-5-11";
    private static final String USER = "S-1-5-21-1-2-3-1001";
    private static final String OTHER = "S-1-5-21-1-2-3-1002";

    private static final int FULL_CONTROL = 0x1F01FF;
    private static final int MODIFY = 0x1301BF;

    private static final String ROOT = "C:\\";
    private static final String PARENT = "C:\\build";
    private static final String OUT = "C:\\build\\out";

    private final Map<String, SecurityDescriptorInfo> folders = new HashMap<>(
            Map.of(ROOT, folder(TRUSTED_INSTALLER), PARENT, folder(ADMINISTRATORS), OUT, folder(USER)));
    private String link;

    private static Ace allow(String sid, int rights) {
        return new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, 0, rights, sid);
    }

    private static SecurityDescriptorInfo folder(String owner, Ace... extra) {
        var aces = new ArrayList<>(List.of(allow(SYSTEM, FULL_CONTROL), allow(ADMINISTRATORS, FULL_CONTROL), allow(USER, FULL_CONTROL),
                allow(OWNER_RIGHTS, FULL_CONTROL), allow(AUTHENTICATED_USERS, 0x1200A9)));
        aces.addAll(List.of(extra));
        return new SecurityDescriptorInfo(owner, false, aces);
    }

    private void verify(String... path) throws IOException {
        WindowsFolderChecks.verifyPrivateFolder(List.of(path), USER, folders::get,
                item -> item.equals(link) ? WindowsSecurity.FILE_ATTRIBUTE_REPARSE_POINT : 0x10, sid -> null);
    }

    private void verify() throws IOException {
        verify(ROOT, PARENT, OUT);
    }

    private void refused(String why) {
        var e = assertThrows(AccessDeniedException.class, this::verify);
        assertTrue(e.getMessage().contains("nothing was written: " + why), e.getMessage());
    }

    @Test
    void aFolderOnlyTheUserAndAdministratorsCanChange_Passes() throws IOException {
        verify();
    }

    // Create files, create folders, write extended attributes, delete what is in it, write attributes
    // (enough to make an empty folder a junction), delete, change permissions, take ownership, generic all,
    // generic write, and modify: what a folder made under a drive's root inherits.
    @ParameterizedTest
    @ValueSource(ints = {0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000, MODIFY})
    void theFolder_GrantingAnyoneElseAWayToChangeIt_IsRefused(int rights) {
        folders.put(OUT, folder(USER, allow(AUTHENTICATED_USERS, rights)));
        refused("'" + OUT + "' grants ");
    }

    @ParameterizedTest
    @ValueSource(ints = {0x40, 0x10000, 0x40000, 0x80000, 0x10000000})
    void aFolderAbove_GrantingAnyoneElseAWayToSwapWhatIsBelow_IsRefused(int rights) {
        folders.put(PARENT, folder(ADMINISTRATORS, allow(OTHER, rights)));
        refused("'" + PARENT + "' grants ");
    }

    @Test
    void aFolderAbove_MayLetOthersCreateEntries_AndPassOnWhatDoesNotApplyToIt() throws IOException {
        folders.put(PARENT, folder(ADMINISTRATORS, allow(AUTHENTICATED_USERS, 0x116),
                new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, WindowsSecurity.INHERIT_ONLY_ACE, MODIFY, AUTHENTICATED_USERS)));
        verify();
    }

    @Test
    void theDriveRoot_MayGrantModify_ButNotDeletingWhatIsInIt() throws IOException {
        folders.put(ROOT, folder(SYSTEM, allow(AUTHENTICATED_USERS, MODIFY)));
        verify();
        assertThrows(AccessDeniedException.class, () -> verify(ROOT)); // written into, it is held to the folder's rule

        folders.put(ROOT, folder(SYSTEM, allow(AUTHENTICATED_USERS, 0x40)));
        refused("'" + ROOT + "' grants ");
    }

    @Test
    void anOwnerWhoIsNeitherTheUserNorAnAdministrator_IsRefused() {
        for (var path : List.of(OUT, PARENT, ROOT)) {
            folders.put(path, folder(OTHER));
            refused("'" + path + "' is owned by " + OTHER + ", not this user, ");
            folders.put(path, folder(null));
            refused("'" + path + "' is owned by an unknown principal");
        }
    }

    @Test
    void aFolderWithNoAccessControlList_IsRefused() {
        folders.put(OUT, new SecurityDescriptorInfo(USER, true, List.of()));
        refused("'" + OUT + "' has no DACL");
    }

    @Test
    void aLinkOnThePath_IsRefused() {
        for (var path : List.of(OUT, PARENT)) {
            link = path;
            refused("'" + path + "' is a symbolic link, junction or other reparse point");
        }
    }

    @Test
    void extendedLength_IsGivenToLongPathsOnly() {
        var name = "a".repeat(250);
        assertEquals("C:\\a", WindowsFolderChecks.extendedLength("C:\\a"));
        assertEquals("\\\\?\\C:\\" + name, WindowsFolderChecks.extendedLength("C:\\" + name));
        assertEquals("\\\\?\\UNC\\server\\share\\" + name, WindowsFolderChecks.extendedLength("\\\\server\\share\\" + name));
        assertEquals("\\\\?\\C:\\" + name, WindowsFolderChecks.extendedLength("\\\\?\\C:\\" + name));
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void realFolders_PassWhenPrivate_AndAreRefusedOnceEveryoneMayModifyThem(@TempDir Path parent) throws Exception {
        var folder = Files.createDirectory(parent.resolve("out"));
        SecureFileSystem.verifyPrivateFolder(folder);

        assertEquals(0, new ProcessBuilder("icacls.exe", parent.toString(), "/grant", "*S-1-1-0:M")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start().waitFor());

        var refused = assertThrows(AccessDeniedException.class, () -> SecureFileSystem.verifyPrivateFolder(parent));
        assertTrue(refused.getMessage().contains("(S-1-1-0)"), refused.getMessage());
        refused = assertThrows(AccessDeniedException.class, () -> SecureFileSystem.verifyPrivateFolder(folder));
        assertTrue(refused.getMessage().contains("'" + parent + "' grants"), refused.getMessage());
    }
}
