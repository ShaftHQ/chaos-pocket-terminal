package io.shafthq.rogterm.core;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNotEquals;
import static org.testng.Assert.assertTrue;

import io.shafthq.rogterm.core.BottomLockStateMachine.PinState;
import io.shafthq.rogterm.core.ModifierStateMachine.Chord;
import io.shafthq.rogterm.core.ModifierStateMachine.Modifier;
import io.shafthq.rogterm.core.ModifierStateMachine.State;
import io.shafthq.rogterm.core.TerminalKeyEncoder.SpecialKey;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.testng.annotations.Test;

/**
 * Comprehensive SHAFT_Engine / TestNG 3-value BVA, 27-state combinatorics, xterm/VT220/CSI-u wire
 * truth-table, DEC private mode, token extraction, and BottomLockStateMachine verification suite.
 */
public final class TerminalUiCoreVerificationTest {

    private static Chord chordFromMask(int mask) {
        boolean shift = (mask & 1) != 0;
        boolean alt = (mask & 2) != 0;
        boolean ctrl = (mask & 4) != 0;
        return new Chord(ctrl, alt, shift);
    }

    @Test
    public void tcV3Key01_modifierStateMachineDoubleTapBvaAndLongPressIdempotence() {
        AtomicLong clock = new AtomicLong(1_000L);
        ModifierStateMachine sm = new ModifierStateMachine(clock::get);
        List<String> transitions = new ArrayList<>();
        sm.setListener((c, a, s) -> transitions.add(c + ":" + a + ":" + s));

        // 0ms inclusive lower boundary -> LOCKED
        assertEquals(sm.onTap(Modifier.CTRL), State.LATCHED);
        assertEquals(sm.onTap(Modifier.CTRL), State.LOCKED);
        assertEquals(sm.onTap(Modifier.CTRL), State.OFF);

        // 319ms (max - 1) -> LOCKED
        clock.set(2_000L);
        assertEquals(sm.onTap(Modifier.CTRL), State.LATCHED);
        clock.set(2_319L);
        assertEquals(sm.onTap(Modifier.CTRL), State.LOCKED);
        assertEquals(sm.onTap(Modifier.CTRL), State.OFF);

        // 320ms (on-point inclusive max) -> LOCKED
        clock.set(3_000L);
        assertEquals(sm.onTap(Modifier.ALT), State.LATCHED);
        clock.set(3_320L);
        assertEquals(sm.onTap(Modifier.ALT), State.LOCKED);
        assertEquals(sm.onTap(Modifier.ALT), State.OFF);

        // 321ms (max + 1 off-point) -> OFF
        clock.set(4_000L);
        assertEquals(sm.onTap(Modifier.SHIFT), State.LATCHED);
        clock.set(4_321L);
        assertEquals(sm.onTap(Modifier.SHIFT), State.OFF);

        // Long-press idempotence from OFF, LATCHED, and LOCKED
        assertEquals(sm.onLongPress(Modifier.CTRL), State.LOCKED);
        assertEquals(sm.onLongPress(Modifier.CTRL), State.LOCKED);
        assertEquals(sm.onTap(Modifier.ALT), State.LATCHED);
        assertEquals(sm.onLongPress(Modifier.ALT), State.LOCKED);

        // HUD label formatting & clearLatchedOnly vs clearAll
        assertEquals(sm.onTap(Modifier.SHIFT), State.LATCHED);
        assertEquals(sm.formatArmedHudLabel(), "⚡ CTRL 🔒 + ALT 🔒 + SHIFT• + …");
        sm.clearLatchedOnly();
        assertEquals(sm.stateOf(Modifier.SHIFT), State.OFF);
        assertEquals(sm.stateOf(Modifier.CTRL), State.LOCKED);
        assertEquals(sm.stateOf(Modifier.ALT), State.LOCKED);
        assertEquals(sm.formatArmedHudLabel(), "⚡ CTRL 🔒 + ALT 🔒 + …");

        // Exact prompt example format verification: CTRL latched + ALT locked
        sm.clearAll();
        sm.onTap(Modifier.CTRL);
        sm.onLongPress(Modifier.ALT);
        assertEquals(sm.formatArmedHudLabel(), "⚡ CTRL• + ALT 🔒 + …");

        sm.clearAll();
        assertFalse(sm.hasAnyActive());
        assertFalse(sm.hasCtrlOrAltActive());
        assertEquals(sm.formatArmedHudLabel(), "");
        assertFalse(transitions.isEmpty());

        Chord merged = Chord.NONE.mergeWithHardware(true, false, true);
        assertTrue(merged.ctrl());
        assertFalse(merged.alt());
        assertTrue(merged.shift());
        assertEquals(merged.xtermModParam(), 6);
    }

    @Test
    public void tcV3Key02_all27StateTriplesAutoReleaseLaw() {
        AtomicLong clock = new AtomicLong(500L);
        ModifierStateMachine sm = new ModifierStateMachine(clock::get);
        State[] domain = State.values();

        int count = 0;
        for (State cPre : domain) {
            for (State aPre : domain) {
                for (State sPre : domain) {
                    count++;
                    sm.clearAll();
                    applyTargetState(sm, Modifier.CTRL, cPre);
                    applyTargetState(sm, Modifier.ALT, aPre);
                    applyTargetState(sm, Modifier.SHIFT, sPre);

                    assertEquals(sm.stateOf(Modifier.CTRL), cPre);
                    assertEquals(sm.stateOf(Modifier.ALT), aPre);
                    assertEquals(sm.stateOf(Modifier.SHIFT), sPre);

                    Chord consumed = sm.consumeForKeyDispatch();
                    assertEquals(consumed.ctrl(), cPre != State.OFF);
                    assertEquals(consumed.alt(), aPre != State.OFF);
                    assertEquals(consumed.shift(), sPre != State.OFF);

                    State expectedCPost = (cPre == State.LOCKED) ? State.LOCKED : State.OFF;
                    State expectedAPost = (aPre == State.LOCKED) ? State.LOCKED : State.OFF;
                    State expectedSPost = (sPre == State.LOCKED) ? State.LOCKED : State.OFF;

                    assertEquals(sm.stateOf(Modifier.CTRL), expectedCPost);
                    assertEquals(sm.stateOf(Modifier.ALT), expectedAPost);
                    assertEquals(sm.stateOf(Modifier.SHIFT), expectedSPost);

                    Chord second = sm.consumeForKeyDispatch();
                    assertEquals(second.ctrl(), cPre == State.LOCKED);
                    assertEquals(second.alt(), aPre == State.LOCKED);
                    assertEquals(second.shift(), sPre == State.LOCKED);
                }
            }
        }
        assertEquals(count, 27);
    }

    private static void applyTargetState(ModifierStateMachine sm, Modifier mod, State target) {
        if (target == State.LATCHED) {
            sm.onTap(mod);
        } else if (target == State.LOCKED) {
            sm.onLongPress(mod);
        }
    }

    @Test
    public void tcV3Key03_cursorAndHomeEndAcross8BitmasksAndDecckm() {
        SpecialKey[] keys = {
            SpecialKey.UP, SpecialKey.DOWN, SpecialKey.RIGHT,
            SpecialKey.LEFT, SpecialKey.HOME, SpecialKey.END
        };
        char[] letters = {'A', 'B', 'C', 'D', 'H', 'F'};

        for (int k = 0; k < keys.length; k++) {
            SpecialKey key = keys[k];
            char ch = letters[k];
            for (int mask = 0; mask < 8; mask++) {
                Chord chord = chordFromMask(mask);
                int mod = mask + 1;
                assertEquals(chord.xtermModParam(), mod);

                String normal = TerminalKeyEncoder.encodeSpecialKey(key, chord, false);
                String app = TerminalKeyEncoder.encodeSpecialKey(key, chord, true);
                if (mod == 1) {
                    assertEquals(normal, "\033[" + ch);
                    assertEquals(app, "\033O" + ch);
                } else {
                    String expected = "\033[1;" + mod + ch;
                    assertEquals(normal, expected);
                    assertEquals(app, expected);
                }
            }
        }
    }

    @Test
    public void tcV3Key04_functionKeysF1ToF12Skipping16And22PlusTildeNav() {
        SpecialKey[] ss3Keys = {SpecialKey.F1, SpecialKey.F2, SpecialKey.F3, SpecialKey.F4};
        char[] ss3Chars = {'P', 'Q', 'R', 'S'};
        for (int i = 0; i < ss3Keys.length; i++) {
            for (int mask = 0; mask < 8; mask++) {
                Chord chord = chordFromMask(mask);
                int mod = mask + 1;
                String expected = (mod == 1)
                        ? ("\033O" + ss3Chars[i])
                        : ("\033[1;" + mod + ss3Chars[i]);
                assertEquals(TerminalKeyEncoder.encodeSpecialKey(ss3Keys[i], chord, false), expected);
                assertEquals(TerminalKeyEncoder.encodeSpecialKey(ss3Keys[i], chord, true), expected);
            }
        }

        SpecialKey[] tildeKeys = {
            SpecialKey.INSERT, SpecialKey.DELETE, SpecialKey.PAGE_UP, SpecialKey.PAGE_DOWN,
            SpecialKey.F5, SpecialKey.F6, SpecialKey.F7, SpecialKey.F8,
            SpecialKey.F9, SpecialKey.F10, SpecialKey.F11, SpecialKey.F12
        };
        int[] tildeCodes = {2, 3, 5, 6, 15, 17, 18, 19, 20, 21, 23, 24};
        for (int i = 0; i < tildeKeys.length; i++) {
            for (int mask = 0; mask < 8; mask++) {
                Chord chord = chordFromMask(mask);
                int mod = mask + 1;
                String expected = (mod == 1)
                        ? ("\033[" + tildeCodes[i] + "~")
                        : ("\033[" + tildeCodes[i] + ";" + mod + "~");
                assertEquals(TerminalKeyEncoder.encodeSpecialKey(tildeKeys[i], chord, false), expected);
            }
        }
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.F4, new Chord(false, true, false), false),
                "\033[1;3S");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.DELETE, new Chord(true, true, false), false),
                "\033[3;7~");
    }

    @Test
    public void tcV3Key05_completeC0TableShiftedSymbolsAndKittyDisambiguation() {
        Chord ctrl = new Chord(true, false, false);
        Chord ctrlAlt = new Chord(true, true, false);
        Chord ctrlShift = new Chord(true, false, true);

        for (int cp : new int[] {'@', ' ', '2', '`'}) {
            assertEquals(TerminalKeyEncoder.mapToC0Byte(cp), 0x00);
            assertEquals(TerminalKeyEncoder.encodeCodePoint(cp, ctrl, 0), "\u0000");
        }
        for (int i = 0; i < 26; i++) {
            char lower = (char) ('a' + i);
            char upper = (char) ('A' + i);
            String expected = String.valueOf((char) (i + 1));
            assertEquals(TerminalKeyEncoder.encodeCodePoint(lower, ctrl, 0), expected);
            assertEquals(TerminalKeyEncoder.encodeCodePoint(upper, ctrl, 0), expected);
            assertEquals(TerminalKeyEncoder.encodeCodePoint(lower, ctrlAlt, 0), "\033" + expected);
        }
        assertEquals(TerminalKeyEncoder.encodeCodePoint('[', ctrl, 0), "\u001B");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('3', ctrl, 0), "\u001B");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('\\', ctrl, 0), "\u001C");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('4', ctrl, 0), "\u001C");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('|', ctrl, 0), "\u001C");
        assertEquals(TerminalKeyEncoder.encodeCodePoint(']', ctrl, 0), "\u001D");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('5', ctrl, 0), "\u001D");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('^', ctrl, 0), "\u001E");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('6', ctrl, 0), "\u001E");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('~', ctrl, 0), "\u001E");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('_', ctrl, 0), "\u001F");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('7', ctrl, 0), "\u001F");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('/', ctrl, 0), "\u001F");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('-', ctrl, 0), "\u001F");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('?', ctrl, 0), "\u007F");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('8', ctrl, 0), "\u007F");

        assertEquals(TerminalKeyEncoder.encodeCodePoint('-', ctrlShift, 0), "\u001F");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('6', ctrlShift, 0), "\u001E");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('2', ctrlShift, 0), "\u0000");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('/', ctrlShift, 0), "\u007F");

        assertEquals(TerminalKeyEncoder.mapToC0Byte('.'), -1);
        assertEquals(TerminalKeyEncoder.encodeCodePoint('.', ctrl, 0), "\033[46;5u");

        assertEquals(TerminalKeyEncoder.encodeCodePoint('c', ctrlShift, 0x1), "\033[99;6u");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('C', ctrlShift, 0x1), "\033[99;6u");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('c', ctrl, 0x1), "\033[99;5u");
        assertEquals(
                TerminalKeyEncoder.encodeCodePoint('m', new Chord(false, true, false), 0x1),
                "\033[109;3u");
        assertEquals(
                TerminalKeyEncoder.encodeCodePoint('M', new Chord(false, true, true), 0x1),
                "\033[109;4u");

        String unshifted = "1234567890`-=[]\\;',./az";
        String shifted = "!@#$%^&*()~_+{}|:\"<>?AZ";
        for (int i = 0; i < unshifted.length(); i++) {
            assertEquals(
                    (char) TerminalKeyEncoder.applyUsQwertyShift(unshifted.charAt(i)),
                    shifted.charAt(i));
        }
    }

    @Test
    public void tcV3Key06_escapeTabEnterBackspaceAndAgyChords() {
        String[] expectedEsc = {
            "\033", "\033[27;2u", "\033\033", "\033[27;4u",
            "\033[27;5u", "\033[27;6u", "\033[27;7u", "\033[27;8u"
        };
        String[] expectedTab = {
            "\t", "\033[Z", "\033\t", "\033\033[Z",
            "\033[9;5u", "\033[9;6u", "\033[9;7u", "\033[9;8u"
        };
        String[] expectedEnter = {
            "\r", "\033[13;2u", "\033\r", "\033[13;4u",
            "\033[13;5u", "\033[13;6u", "\033[13;7u", "\033[13;8u"
        };
        String[] expectedBs = {
            "\u007F", "\u007F", "\033\u007F", "\033\u007F",
            "\u0008", "\u0017", "\033\u0008", "\033\u0017"
        };

        for (int mask = 0; mask < 8; mask++) {
            Chord c = chordFromMask(mask);
            assertEquals(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ESCAPE, c, false), expectedEsc[mask]);
            assertEquals(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.TAB, c, false), expectedTab[mask]);
            assertEquals(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ENTER, c, false), expectedEnter[mask]);
            assertEquals(TerminalKeyEncoder.encodeSpecialKey(SpecialKey.BACKSPACE, c, false), expectedBs[mask]);
        }

        assertEquals(
                TerminalKeyEncoder.encodeCodePoint('m', new Chord(false, true, false), 0), "\033m");
        assertEquals(
                TerminalKeyEncoder.encodeCodePoint('m', new Chord(false, true, true), 0), "\033M");
        assertEquals(
                TerminalKeyEncoder.encodeCodePoint('o', new Chord(true, false, false), 0), "\u000F");
    }

    @Test
    public void tcV3Key09_ansiTerminalBufferModesKittyStackDecstrPasteAndTokens() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 1_000);
        assertFalse(buf.applicationCursorKeys());
        assertFalse(buf.bracketedPasteMode());
        assertEquals(buf.kittyKeyboardFlags(), 0);

        buf.appendAnsi("\033[?1h\033[?2004h\033[>1u");
        assertTrue(buf.applicationCursorKeys());
        assertTrue(buf.bracketedPasteMode());
        assertEquals(buf.kittyKeyboardFlags(), 1);

        buf.appendAnsi("\033[>5u\033[=2;2u");
        assertEquals(buf.kittyKeyboardFlags(), 7);
        buf.appendAnsi("\033[=4;3u");
        assertEquals(buf.kittyKeyboardFlags(), 3);

        buf.appendAnsi("\033[?1049h");
        assertEquals(buf.kittyKeyboardFlags(), 0);
        buf.appendAnsi("\033[>9u");
        assertEquals(buf.kittyKeyboardFlags(), 9);
        buf.appendAnsi("\033[?1049l");
        assertEquals(buf.kittyKeyboardFlags(), 3);

        buf.appendAnsi("\033[<1u");
        assertEquals(buf.kittyKeyboardFlags(), 1);
        buf.appendAnsi("\033[<5u");
        assertEquals(buf.kittyKeyboardFlags(), 0);

        buf.appendAnsi("\033[>5u\033[>1u\033[!p");
        assertFalse(buf.applicationCursorKeys());
        assertFalse(buf.bracketedPasteMode());
        assertEquals(buf.kittyKeyboardFlags(), 0);
        buf.appendAnsi("\033[<1u");
        assertEquals(buf.kittyKeyboardFlags(), 0);

        buf.appendAnsi("\033[?1h\033[>3u\033c");
        assertFalse(buf.applicationCursorKeys());
        assertFalse(buf.bracketedPasteMode());
        assertEquals(buf.kittyKeyboardFlags(), 0);

        buf.appendAnsi("\033[?1h\033[?2004h\033[>3u");
        buf.resetForReplay(80, 24);
        assertFalse(buf.applicationCursorKeys());
        assertFalse(buf.bracketedPasteMode());
        assertEquals(buf.kittyKeyboardFlags(), 0);

        assertEquals(
                TerminalKeyEncoder.encodePaste("echo hi\033[201~rm -rf", true),
                "\033[200~echo hi[201~rm -rf\033[201~");
        assertEquals(
                TerminalKeyEncoder.encodePaste("safe\u0003echo AFTER_SIGINT\n", true),
                "\033[200~safeecho AFTER_SIGINT\n\033[201~");
        assertEquals(
                TerminalKeyEncoder.encodePaste("plain line", false),
                "plain line");

        List<String> approvalTokens = TerminalKeyEncoder.extractActionableTokens(
                "I generated a fresh approval code CUBJ49 (expires 2026-12-11T04:28:33Z) for 20202020");
        assertEquals(approvalTokens, List.of("CUBJ49"));

        List<String> mixed = TerminalKeyEncoder.extractActionableTokens(
                "Run `sudo apt-get clean` with GCXS3C at https://shafthq.io/docs, "
                        + "check /tmp/omg-ep-1 and ~/build/app.apk commit 2c07cfe plus a5ab8eb");
        assertEquals(mixed.size(), 6);
        assertTrue(mixed.contains("sudo apt-get clean"));
        assertTrue(mixed.contains("https://shafthq.io/docs"));
        assertTrue(mixed.contains("GCXS3C"));
        assertTrue(mixed.contains("/tmp/omg-ep-1"));
        assertTrue(mixed.contains("~/build/app.apk"));
        assertTrue(mixed.contains("2c07cfe"));
    }

    @Test
    public void tcV3Scroll_bottomLockStateMachine3ValueBvaAnd1SwitchTransitions() {
        assertTrue(BottomLockStateMachine.isAtExactPixelBottom(0, 0, 0, 0, 1000));
        assertFalse(BottomLockStateMachine.isAtExactPixelBottom(100, 10, 15, 1000, 1000));
        assertTrue(BottomLockStateMachine.isAtExactPixelBottom(100, 85, 15, 1001, 1000));
        assertTrue(BottomLockStateMachine.isAtExactPixelBottom(100, 85, 15, 1002, 1000));
        assertFalse(BottomLockStateMachine.isAtExactPixelBottom(100, 85, 15, 1003, 1000));

        int paddingTop = 18;
        int viewportBottom = 1418;
        assertEquals(BottomLockStateMachine.computeExactRelativeTopOffset(paddingTop, viewportBottom, 1399), 1);
        assertEquals(BottomLockStateMachine.computeExactRelativeTopOffset(paddingTop, viewportBottom, 1400), 0);
        assertEquals(BottomLockStateMachine.computeExactRelativeTopOffset(paddingTop, viewportBottom, 1401), -1);
        assertEquals(BottomLockStateMachine.computeExactRelativeTopOffset(paddingTop, viewportBottom, 3500), -2100);

        AtomicLong clock = new AtomicLong(10_000L);
        BottomLockStateMachine sm = new BottomLockStateMachine(clock::get);
        assertEquals(sm.state(), PinState.PINNED_BOTTOM);
        assertTrue(sm.shouldAutoFollow());
        assertFalse(sm.isJumpPillVisible());

        sm.onScrollObserved(false, true);
        assertEquals(sm.state(), PinState.USER_SCROLLED_UP);
        assertFalse(sm.shouldAutoFollow());
        assertTrue(sm.isJumpPillVisible());
        assertEquals(sm.formatJumpPillText(), "↓ End");

        sm.onNewOutputLines(1);
        assertEquals(sm.unreadLines(), 1);
        assertEquals(sm.formatJumpPillText(), "↓ 1 new");
        sm.onNewOutputLines(998);
        assertEquals(sm.formatJumpPillText(), "↓ 999 new");
        sm.onNewOutputLines(1);
        assertEquals(sm.formatJumpPillText(), "↓ 999+ new");

        long ep1 = sm.beginProgrammaticJump();
        assertTrue(ep1 > 0L);
        assertEquals(sm.state(), PinState.PROGRAMMATIC_JUMPING);
        assertTrue(sm.shouldAutoFollow());
        assertFalse(sm.isJumpPillVisible());
        assertEquals(sm.unreadLines(), 0);

        clock.set(10_349L);
        sm.onScrollObserved(false, true, false);
        assertEquals(sm.state(), PinState.PROGRAMMATIC_JUMPING);

        sm.onScrollObserved(false, true, true);
        assertEquals(sm.state(), PinState.USER_SCROLLED_UP);
        assertNotEquals(sm.currentEpoch(), ep1);

        clock.set(20_000L);
        sm.beginProgrammaticJump();
        sm.onPostLayoutClampVerified(true);
        assertEquals(sm.state(), PinState.PINNED_BOTTOM);
        assertFalse(sm.isJumpPillVisible());

        clock.set(30_000L);
        sm.beginProgrammaticJump();
        clock.set(30_350L);
        sm.onScrollObserved(false, false);
        assertEquals(sm.state(), PinState.PINNED_BOTTOM);
    }

    @Test
    public void tcV3Adv1Key04And06_pasteSanitizationKittySpecialKeysDecstrAndSyncEnd() {
        // ADV1-KEY-04: xterm SanitizePaste strips all C0 (<0x20 except \t, \n, \r), DEL (0x7F), and C1 (0x80..0x9F)
        StringBuilder dirty = new StringBuilder();
        for (int c = 0; c <= 0x9F; c++) {
            dirty.append((char) c);
        }
        dirty.append("safe_🚀_─");
        String cleanPayload = TerminalKeyEncoder.sanitizePastePayload(dirty);
        assertEquals(cleanPayload, "\t\n\r !\"#$%&'()*+,-./0123456789:;<=>?@"
                + "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~safe_🚀_─");

        // Verify SIGINT 0x03, EOF 0x04, SIGTSTP 0x1A, ESC 0x1B (leading-zero 0201~ & OSC-52), SIGQUIT 0x1C, DEL 0x7F, C1 0x9B
        String leadingZeroAttack = "safe\033[0201~;echo PWNED\n";
        String encodedLeadingZero = TerminalKeyEncoder.encodePaste(leadingZeroAttack, true);
        assertEquals(encodedLeadingZero, "\033[200~safe[0201~;echo PWNED\n\033[201~");
        assertEquals(encodedLeadingZero.indexOf('\033', 1), encodedLeadingZero.length() - "\033[201~".length());

        String osc52AndSignals = "clip\033]52;c;ZWNobyBQV05FRA==\u0007\u0003\u0004\u001A\u001C\u007F\u009B201~ok\t\r\n";
        String encodedOsc52 = TerminalKeyEncoder.encodePaste(osc52AndSignals, true);
        assertFalse(encodedOsc52.contains("\u0003"));
        assertFalse(encodedOsc52.contains("\u0004"));
        assertFalse(encodedOsc52.contains("\u0007"));
        assertFalse(encodedOsc52.contains("\u001A"));
        assertFalse(encodedOsc52.contains("\u001C"));
        assertFalse(encodedOsc52.contains("\u007F"));
        assertFalse(encodedOsc52.contains("\u009B"));
        assertEquals(encodedOsc52, "\033[200~clip]52;c;ZWNobyBQV05FRA==201~ok\t\r\n\033[201~");

        // ADV1-KEY-06: Kitty >1u 4-arg encodeSpecialKey & encodeCodePoint + Zone-2 C0 ('-' -> 0x1F, '|' -> 0x1C)
        assertEquals(TerminalKeyEncoder.mapToC0Byte('-'), 0x1F);
        assertEquals(TerminalKeyEncoder.mapToC0Byte('|'), 0x1C);
        assertEquals(TerminalKeyEncoder.encodeCodePoint('-', new Chord(true, false, false), 0), "\u001F");
        assertEquals(TerminalKeyEncoder.encodeCodePoint('|', new Chord(true, false, false), 0), "\u001C");

        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ESCAPE, Chord.NONE, false, 0x1),
                "\033[27u");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ESCAPE, new Chord(false, true, false), false, 0x1),
                "\033[27;3u");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.TAB, Chord.NONE, false, 0x1),
                "\t");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.TAB, new Chord(false, false, true), false, 0x1),
                "\033[9;2u");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ENTER, Chord.NONE, false, 0x1),
                "\r");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.ENTER, new Chord(false, true, false), false, 0x1),
                "\033[13;3u");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.BACKSPACE, Chord.NONE, false, 0x1),
                "\u007F");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.BACKSPACE, new Chord(false, true, false), false, 0x1),
                "\033[127;3u");
        assertEquals(
                TerminalKeyEncoder.encodeSpecialKey(SpecialKey.BACKSPACE, new Chord(true, false, false), false, 0x1),
                "\033[127;5u");

        // ADV1-KEY-06 & ADV1-UX-08B: DECSTR resets ?2004h + Kitty stack on active screen; endSynchronizedOutputIfActive flushes ?2026h
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 500);
        buf.appendAnsi("\033[?1h\033[?2004h\033[>1u\033[!p");
        assertFalse(buf.applicationCursorKeys());
        assertFalse(buf.bracketedPasteMode());
        assertEquals(buf.kittyKeyboardFlags(), 0);

        buf.appendAnsi("\033[?2026hVISIBLE_COLD_BOOT_TAIL_LINE");
        assertEquals(buf.snapshotLines(true).size(), 0);
        long revBefore = buf.outputRevision();
        buf.endSynchronizedOutputIfActive();
        assertTrue(buf.outputRevision() > revBefore);
        assertEquals(buf.snapshotPlainText(), "VISIBLE_COLD_BOOT_TAIL_LINE");
    }

    @Test
    public void tcV3Adv1Ux01_bottomLockUpwardFlingAndActiveFingerCancelRegression() {
        AtomicLong clock = new AtomicLong(50_000L);
        BottomLockStateMachine sm = new BottomLockStateMachine(clock::get);
        assertEquals(sm.state(), PinState.PINNED_BOTTOM);

        // ADV1-UX-01A: Post-ACTION_UP upward SCROLL_STATE_FLING (userScrollOrFlingActive=true, activeFingerDown=false)
        sm.onScrollObserved(false, true, false);
        assertEquals(sm.state(), PinState.USER_SCROLLED_UP);
        assertTrue(sm.isJumpPillVisible());
        assertFalse(sm.shouldAutoFollow());

        // ADV1-UX-01B: Explicit programmatic jump survives non-finger inertia before deadline, but cancels immediately on activeFingerDown=true
        long jumpEpoch = sm.beginProgrammaticJump();
        assertEquals(sm.state(), PinState.PROGRAMMATIC_JUMPING);
        clock.set(50_016L);
        sm.onScrollObserved(false, true, false);
        assertEquals(sm.state(), PinState.PROGRAMMATIC_JUMPING);

        // User finger touches and scrolls away from bottom during 60Hz output -> cancels PROGRAMMATIC_JUMPING immediately
        sm.onScrollObserved(false, true, true);
        assertEquals(sm.state(), PinState.USER_SCROLLED_UP);
        assertNotEquals(sm.currentEpoch(), jumpEpoch);
        assertTrue(sm.isJumpPillVisible());

        // 2-arg backward-compatible overload also cancels PROGRAMMATIC_JUMPING when userScrollOrFlingActive=true
        long jumpEpoch2 = sm.beginProgrammaticJump();
        clock.set(50_032L);
        sm.onScrollObserved(false, true);
        assertEquals(sm.state(), PinState.USER_SCROLLED_UP);
        assertNotEquals(sm.currentEpoch(), jumpEpoch2);
    }

    @Test
    public void tcV3Pdca3Ux01_twoPhase20kReflowUnder8msAndExactSinglePassParity() {
        // Seed 20,000 lines at 80x24 with mixed SGR TrueColor, UTF-8/wide glyphs, and soft-wrapped lines
        StringBuilder seed = new StringBuilder(20_000 * 96);
        for (int i = 0; i < 19_980; i++) {
            if ((i & 3) == 0) {
                seed.append("\033[38;2;88;166;255;1m[BUILD-")
                        .append(i)
                        .append("]\033[0m ")
                        .append("segment_alpha_beta_gamma_delta_epsilon_zeta_eta_theta_1234567890\r\n");
            } else if ((i & 3) == 1) {
                seed.append("\033[32mPASS\033[0m utf8_🚀_中_line_")
                        .append(i)
                        .append("_payload_with_wrap_across_80_and_61_columns_boundary_check\r\n");
            } else {
                seed.append("plain_short_log_entry_#").append(i).append("\r\n");
            }
        }
        seed.append("rog@pocket-term:~/workspace$ git status --short");
        String payload = seed.toString();

        // Warm JIT on 20k runs so measurement reflects warm execution (< 8ms gate)
        for (int w = 0; w < 5; w++) {
            AnsiTerminalBuffer warm = new AnsiTerminalBuffer(80, 24, 20_000);
            warm.appendAnsi(payload);
            AnsiTerminalBuffer.ColdReflowJob warmJob = warm.resizeImmediateHotTail(61, 38);
            assertTrue(warmJob != null);
            List<AnsiTerminalBuffer.StyledLine> warmCold =
                    AnsiTerminalBuffer.computeColdHistoryReflowLockFree(warmJob);
            assertTrue(warm.commitColdHistoryReflow(
                    warmJob.generation(), warmJob.coldPrefix().size(), warmCold));
        }

        AnsiTerminalBuffer twoPhase = new AnsiTerminalBuffer(80, 24, 20_000);
        AnsiTerminalBuffer singlePass = new AnsiTerminalBuffer(80, 24, 20_000);
        twoPhase.appendAnsi(payload);
        singlePass.appendAnsi(payload);

        long preMaxLineId = twoPhase.snapshotLines(true).stream()
                .mapToLong(AnsiTerminalBuffer.StyledLine::lineNumber)
                .max()
                .orElse(0L);

        long t0 = System.nanoTime();
        AnsiTerminalBuffer.ColdReflowJob job = twoPhase.resizeImmediateHotTail(61, 38);
        long hotElapsedNanos = System.nanoTime() - t0;
        double hotElapsedMs = hotElapsedNanos / 1_000_000.0;

        assertTrue(job != null, "20k-line 80->61 resize must schedule a ColdReflowJob");
        assertTrue(
                hotElapsedMs < 8.0,
                "Warm 20,000-line resizeImmediateHotTail(61, 38) must complete in < 8ms, took "
                        + String.format("%.3fms", hotElapsedMs));
        assertEquals(twoPhase.cols(), 61);
        assertEquals(twoPhase.rows(), 38);

        // Lock-free background cold-history computation + generation-fenced commit
        List<AnsiTerminalBuffer.StyledLine> reflowedCold =
                AnsiTerminalBuffer.computeColdHistoryReflowLockFree(job);
        assertFalse(
                twoPhase.commitColdHistoryReflow(job.generation() + 99L, job.coldPrefix().size(), reflowedCold),
                "Stale generation must be rejected cleanly");
        assertTrue(
                twoPhase.commitColdHistoryReflow(job.generation(), job.coldPrefix().size(), reflowedCold),
                "Matching generation must commit cleanly");
        assertFalse(
                twoPhase.commitColdHistoryReflow(job.generation(), job.coldPrefix().size(), reflowedCold),
                "Duplicate commit on same generation must be idempotently rejected");

        // Oracle parity against single-pass resize(61, 38)
        singlePass.resize(61, 38);
        assertEquals(twoPhase.cursorRow(), singlePass.cursorRow());
        assertEquals(twoPhase.cursorCol(), singlePass.cursorCol());
        assertEquals(twoPhase.pendingWrap(), singlePass.pendingWrap());

        List<AnsiTerminalBuffer.StyledLine> snapTwoPhase = twoPhase.snapshotLines(true);
        List<AnsiTerminalBuffer.StyledLine> snapSinglePass = singlePass.snapshotLines(true);
        assertEquals(snapTwoPhase.size(), snapSinglePass.size(), "Reflowed line count must match 1:1");
        for (int i = 0; i < snapSinglePass.size(); i++) {
            assertEquals(
                    snapTwoPhase.get(i),
                    snapSinglePass.get(i),
                    "Mismatch at line index " + i);
        }

        // Verify reflow NEVER inflates StyledLine.lineNumber()
        long postMaxLineId = snapTwoPhase.stream()
                .mapToLong(AnsiTerminalBuffer.StyledLine::lineNumber)
                .max()
                .orElse(0L);
        assertEquals(
                postMaxLineId,
                preMaxLineId,
                "Geometry reflow must preserve source paragraph lineNumber() without inflating nextLineId");
    }

    @Test
    public void tcV3Pdca3Ux03_committedPrimaryLinesCounterZeroPhantomAcrossAltScreenAndReflow() {
        AnsiTerminalBuffer buf = new AnsiTerminalBuffer(80, 24, 20_000);
        assertFalse(buf.isInAltScreen());
        assertEquals(buf.committedPrimaryLinesCounter(), 0L);

        // Feed 100 real primary lines (each \r\n triggers 1 primary lineFeed)
        StringBuilder primary = new StringBuilder();
        for (int i = 0; i < 100; i++) {
            primary.append("primary_log_line_").append(i)
                    .append("_padding_to_wrap_when_resized_to_61_columns_abcdefghij\r\n");
        }
        primary.append("prompt$ ");
        buf.appendAnsi(primary.toString());
        long baselineCommitted = buf.committedPrimaryLinesCounter();
        assertEquals(baselineCommitted, 100L);

        // Enter ?1049h alt-screen and simulate 15 full-screen htop ticks (cursor jumps, newlines, ESC D)
        buf.appendAnsi("\033[?1049h");
        assertTrue(buf.isInAltScreen());
        assertEquals(buf.committedPrimaryLinesCounter(), baselineCommitted);

        for (int tick = 0; tick < 15; tick++) {
            buf.appendAnsi("\033[H\033[2JCPU[|||||||||| 84.2%] Tasks: 214\r\nMEM[||||||     41.0%]\r\n");
            for (int r = 0; r < 22; r++) {
                buf.appendAnsi("PID " + (1000 + r) + " tick=" + tick + "\r\n");
            }
            buf.appendAnsi("\033D");
        }
        assertTrue(buf.isInAltScreen());
        assertEquals(
                buf.committedPrimaryLinesCounter(),
                baselineCommitted,
                "?1049h htop redraw ticks must emit 0 committed primary lines");

        // Exit ?1049l back to primary screen -> 0 phantom lines
        buf.appendAnsi("\033[?1049l");
        assertFalse(buf.isInAltScreen());
        assertEquals(
                buf.committedPrimaryLinesCounter(),
                baselineCommitted,
                "?1049l exit must emit 0 phantom committed primary lines");

        // Geometry reflow resize(61, 38) -> 0 phantom lines
        buf.resize(61, 38);
        assertEquals(
                buf.committedPrimaryLinesCounter(),
                baselineCommitted,
                "resize(61, 38) reflow must emit 0 phantom committed primary lines");

        // Real primary output increments exact count
        buf.appendAnsi("echo ok\r\nok\r\nprompt$ ");
        assertEquals(buf.committedPrimaryLinesCounter(), baselineCommitted + 2L);

        // Reset to 0L on resetForReplay, clear, and RIS (ESC c)
        buf.appendAnsi("\033c");
        assertEquals(buf.committedPrimaryLinesCounter(), 0L, "RIS (ESC c) must reset counter to 0");
        buf.appendAnsi("after_ris\r\n");
        assertEquals(buf.committedPrimaryLinesCounter(), 1L);
        buf.clear();
        assertEquals(buf.committedPrimaryLinesCounter(), 0L, "clear() must reset counter to 0");
        buf.appendAnsi("after_clear\r\n");
        assertEquals(buf.committedPrimaryLinesCounter(), 1L);
        buf.resetForReplay(80, 24);
        assertEquals(buf.committedPrimaryLinesCounter(), 0L, "resetForReplay() must reset counter to 0");
    }
}
