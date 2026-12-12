package io.shafthq.rogterm.android;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Rect;
import android.text.Editable;
import android.text.Selection;
import android.view.KeyEvent;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputConnectionWrapper;
import android.widget.EditText;
import io.shafthq.rogterm.core.ModifierStateMachine;
import io.shafthq.rogterm.core.TerminalKeyEncoder;
import io.shafthq.rogterm.core.TerminalKeyEncoder.SpecialKey;

/**
 * Dual-Mode ({@code ⚡ Raw} & {@code ⏎ Line}) Soft-IME Chord & Paste Interceptor for Chaos Pocket
 * Terminal. Preserves all Stage-2 IME composing invariants while clearing latched {@code SHIFT •}
 * on multi-character IME word commits in {@code ⏎ Line} mode.
 */
final class RawTerminalEditText extends EditText {

    interface ImeInterceptorCallback {
        boolean isRawModeActive();

        ModifierStateMachine.Chord peekChord();

        ModifierStateMachine.Chord consumeChordForKeyDispatch();

        void clearLatchedModifiers();

        boolean isDecckm();

        boolean isBracketedPaste();

        int kittyFlags();

        void dispatchRawWire(String wireSeq);

        void onPasteRequest(String pasteText);

        void onLineSubmitAction();

        boolean onKeyEvent(KeyEvent event);
    }

    private final ImeInterceptorCallback imeCallback;
    private String preArmComposingWord = null;
    // ADV3-KEY-01: Promoted from anonymous InputConnectionWrapper so out-of-band toolbar keys,
    // hardware keys, tab switches, focus changes, and cursor taps deterministically clear state!
    private String virtualInterceptedComposing = null;
    private String lastShiftedComposingSource = null;
    private boolean inInternalImeDispatch = false;

    RawTerminalEditText(Context context, ImeInterceptorCallback imeCallback) {
        super(context);
        this.imeCallback = imeCallback;
    }

    void resetVirtualComposingState() {
        if (!inInternalImeDispatch) {
            virtualInterceptedComposing = null;
            lastShiftedComposingSource = null;
        }
    }

    @Override
    protected void onFocusChanged(
            boolean focused, int direction, Rect previouslyFocusedRect) {
        resetVirtualComposingState();
        super.onFocusChanged(focused, direction, previouslyFocusedRect);
    }

    @Override
    protected void onSelectionChanged(int selStart, int selEnd) {
        resetVirtualComposingState();
        super.onSelectionChanged(selStart, selEnd);
    }

    @Override
    public void setText(CharSequence text, BufferType type) {
        resetVirtualComposingState();
        super.setText(text, type);
    }

    static int countLines(CharSequence text) {
        if (text == null || text.length() == 0) {
            return 0;
        }
        int lines = 1;
        for (int i = 0, n = text.length(); i < n; i++) {
            char c = text.charAt(i);
            if (c == '\n') {
                lines++;
            } else if (c == '\r') {
                lines++;
                if (i + 1 < n && text.charAt(i + 1) == '\n') {
                    i++;
                }
            }
        }
        return lines;
    }

    private static String extractPlainClipboardText(Context ctx) {
        if (ctx == null) {
            return "";
        }
        ClipboardManager cm =
                (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null || !cm.hasPrimaryClip()) {
            return "";
        }
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() <= 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0, n = clip.getItemCount(); i < n; i++) {
            ClipData.Item item = clip.getItemAt(i);
            if (item == null) {
                continue;
            }
            CharSequence coerced = item.coerceToText(ctx);
            if (coerced != null && coerced.length() > 0) {
                if (sb.length() > 0) {
                    sb.append('\n');
                }
                sb.append(coerced.toString());
            }
        }
        return sb.toString();
    }

    @Override
    public boolean onTextContextMenuItem(int id) {
        if (id == android.R.id.paste || id == android.R.id.pasteAsPlainText) {
            resetVirtualComposingState();
            clearPreArmComposingWord();
            clearActiveComposingSpansInPlace();
            String plain = extractPlainClipboardText(getContext());
            if (plain.isEmpty()) {
                if (imeCallback != null) {
                    imeCallback.onPasteRequest("");
                }
                return true;
            }
            if (imeCallback != null
                    && (imeCallback.isRawModeActive()
                            || plain.length() > TerminalUiKit.LARGE_PASTE_CHAR_THRESHOLD
                            || countLines(plain) > TerminalUiKit.LARGE_PASTE_LINE_THRESHOLD)) {
                imeCallback.clearLatchedModifiers();
                imeCallback.onPasteRequest(plain);
                return true;
            }
            if (imeCallback != null) {
                imeCallback.clearLatchedModifiers();
            }
            Editable ed = getEditableText();
            if (ed != null) {
                int min = 0;
                int max = ed.length();
                if (isFocused()) {
                    int selStart = getSelectionStart();
                    int selEnd = getSelectionEnd();
                    min = Math.max(0, Math.min(selStart, selEnd));
                    max = Math.max(0, Math.max(selStart, selEnd));
                }
                Selection.setSelection(ed, max);
                ed.replace(min, max, plain);
            } else {
                setText(plain);
                if (getText() != null) {
                    Selection.setSelection(getText(), getText().length());
                }
            }
            return true;
        }
        return super.onTextContextMenuItem(id);
    }

    void capturePreArmComposingWord() {
        Editable ed = getEditableText();
        if (ed != null && ed.length() > 0) {
            int cs = BaseInputConnection.getComposingSpanStart(ed);
            int ce = BaseInputConnection.getComposingSpanEnd(ed);
            if (cs >= 0 && ce > cs && ce <= ed.length()) {
                preArmComposingWord = ed.subSequence(cs, ce).toString();
                return;
            }
        }
        preArmComposingWord = null;
    }

    void clearPreArmComposingWord() {
        preArmComposingWord = null;
    }

    private static boolean isRegionalIndicator(int cp) {
        return cp >= 0x1F1E6 && cp <= 0x1F1FF;
    }

    private static boolean isEmojiClusterContinuation(int cp) {
        if (cp == 0x200D
                || cp == 0xFE0E
                || cp == 0xFE0F
                || cp == 0x20E3
                || (cp >= 0x1F3FB && cp <= 0x1F3FF)
                || (cp >= 0xE0020 && cp <= 0xE007F)) {
            return true;
        }
        int type = Character.getType(cp);
        return type == Character.NON_SPACING_MARK
                || type == Character.ENCLOSING_MARK
                || type == Character.COMBINING_SPACING_MARK;
    }

    private static boolean isEmojiBaseOrConstituent(int cp, boolean hasKeycapMark) {
        if (isEmojiClusterContinuation(cp)
                || isRegionalIndicator(cp)
                || (cp >= 0x1F000 && cp <= 0x1FAFF)
                || (cp >= 0x203C && cp <= 0x3299)) {
            return true;
        }
        if (hasKeycapMark && (cp == '#' || cp == '*' || (cp >= '0' && cp <= '9'))) {
            return true;
        }
        int type = Character.getType(cp);
        return type == Character.OTHER_SYMBOL || type == Character.MODIFIER_SYMBOL;
    }

    /**
     * ADV2-KEY-05: Detects single-grapheme non-ASCII multi-codepoint emoji sequences (e.g.
     * skin-tone {@code 👍🏽}, VS-16 {@code ⚡️}, ZWJ {@code 👨‍💻}, regional flag {@code 🇪🇬},
     * keycap {@code 1️⃣}) of {@code <= 8} code points with zero whitespace or controls so
     * {@code ⚡ Raw} mode emits them directly without {@code \033[200~..\033[201~} paste wrap.
     */
    static boolean isSingleEmojiCluster(String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        int len = text.length();
        int cpCount = Character.codePointCount(text, 0, len);
        if (cpCount < 2 || cpCount > 8) {
            return false;
        }
        boolean hasNonAscii = false;
        boolean hasKeycapMark = text.indexOf(0x20E3) >= 0;
        int idx = 0;
        int firstCp = -1;
        int prevCp = -1;
        for (int off = 0; off < len; ) {
            int cp = text.codePointAt(off);
            off += Character.charCount(cp);
            if (Character.isWhitespace(cp) || Character.isISOControl(cp)) {
                return false;
            }
            if (cp > 0x7F) {
                hasNonAscii = true;
            }
            if (!isEmojiBaseOrConstituent(cp, hasKeycapMark)) {
                return false;
            }
            if (idx == 0) {
                firstCp = cp;
            } else {
                boolean glued =
                        isEmojiClusterContinuation(cp)
                                || prevCp == 0x200D
                                || (idx == 1
                                        && cpCount == 2
                                        && isRegionalIndicator(firstCp)
                                        && isRegionalIndicator(cp));
                if (!glued) {
                    return false;
                }
            }
            prevCp = cp;
            idx++;
        }
        return hasNonAscii;
    }

    /**
     * Exact common-prefix + common-suffix single-codepoint diff between {@code incoming} and
     * {@code base}. Never guesses trailing characters!
     */
    private static int matchSingleInsertedCodePoint(String incoming, String base) {
        if (incoming == null || base == null || incoming.length() <= base.length()) {
            return -1;
        }
        int baseLen = base.length();
        int inLen = incoming.length();
        int prefixChars = 0;
        while (prefixChars < baseLen
                && prefixChars < inLen
                && base.charAt(prefixChars) == incoming.charAt(prefixChars)) {
            prefixChars++;
        }
        if (prefixChars > 0
                && prefixChars < inLen
                && Character.isLowSurrogate(incoming.charAt(prefixChars))) {
            prefixChars--;
        }

        int maxSuffix = Math.min(baseLen - prefixChars, inLen - prefixChars);
        int suffixChars = 0;
        while (suffixChars < maxSuffix
                && base.charAt(baseLen - 1 - suffixChars)
                        == incoming.charAt(inLen - 1 - suffixChars)) {
            suffixChars++;
        }
        int insertEnd = inLen - suffixChars;
        if (suffixChars > 0
                && insertEnd > prefixChars
                && insertEnd < inLen
                && Character.isLowSurrogate(incoming.charAt(insertEnd))) {
            suffixChars--;
            insertEnd = inLen - suffixChars;
        }

        if (prefixChars + suffixChars == baseLen
                && insertEnd > prefixChars
                && Character.codePointCount(incoming, prefixChars, insertEnd) == 1) {
            return Character.codePointAt(incoming, prefixChars);
        }
        return -1;
    }

    private static String extractWordAroundCursor(Editable ed) {
        int len = ed.length();
        int cursor = Selection.getSelectionStart(ed);
        if (cursor < 0 || cursor > len || Selection.getSelectionEnd(ed) != cursor) {
            return null;
        }
        int ws = cursor;
        while (ws > 0 && !Character.isWhitespace(ed.charAt(ws - 1))) {
            ws--;
        }
        int we = cursor;
        while (we < len && !Character.isWhitespace(ed.charAt(we))) {
            we++;
        }
        return we > ws ? ed.subSequence(ws, we).toString() : null;
    }

    private int extractSingleNewlyTypedCodePoint(CharSequence incoming) {
        if (incoming == null || incoming.length() == 0) {
            return -1;
        }
        if (Character.codePointCount(incoming, 0, incoming.length()) == 1) {
            return Character.codePointAt(incoming, 0);
        }
        String inStr = incoming.toString();
        Editable ed = getEditableText();
        if (ed != null && ed.length() > 0) {
            int compStart = BaseInputConnection.getComposingSpanStart(ed);
            int compEnd = BaseInputConnection.getComposingSpanEnd(ed);
            if (compStart >= 0 && compEnd > compStart && compEnd <= ed.length()) {
                String activeComp = ed.subSequence(compStart, compEnd).toString();
                int cp = matchSingleInsertedCodePoint(inStr, activeComp);
                if (cp >= 0) {
                    return cp;
                }
            }
        }
        if (preArmComposingWord != null && !preArmComposingWord.isEmpty()) {
            int cp = matchSingleInsertedCodePoint(inStr, preArmComposingWord);
            if (cp >= 0) {
                return cp;
            }
        }
        if (ed != null && ed.length() > 0) {
            String cursorWord = extractWordAroundCursor(ed);
            if (cursorWord != null) {
                int cp = matchSingleInsertedCodePoint(inStr, cursorWord);
                if (cp >= 0) {
                    return cp;
                }
            }
            int cp = matchSingleInsertedCodePoint(inStr, ed.toString());
            if (cp >= 0) {
                return cp;
            }
        }
        return -1;
    }

    private void clearActiveComposingSpansInPlace() {
        Editable ed = getEditableText();
        if (ed != null) {
            BaseInputConnection.removeComposingSpans(ed);
        }
    }

    private void dispatchSingleCodePointWithChord(int cp) {
        preArmComposingWord = null;
        clearActiveComposingSpansInPlace();
        ModifierStateMachine.Chord chord = imeCallback.consumeChordForKeyDispatch();
        String wire =
                (cp == '\n' || cp == '\r')
                        ? TerminalKeyEncoder.encodeSpecialKey(
                                SpecialKey.ENTER,
                                chord,
                                imeCallback.isDecckm(),
                                imeCallback.kittyFlags())
                        : TerminalKeyEncoder.encodeCodePoint(
                                cp, chord, imeCallback.kittyFlags());
        imeCallback.dispatchRawWire(wire);
    }

    @Override
    public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
        resetVirtualComposingState();
        InputConnection base = super.onCreateInputConnection(outAttrs);
        if (outAttrs != null) {
            outAttrs.imeOptions |=
                    EditorInfo.IME_FLAG_NO_EXTRACT_UI | EditorInfo.IME_FLAG_NO_FULLSCREEN;
        }
        if (base == null) {
            return null;
        }
        return new InputConnectionWrapper(base, true) {
            @Override
            public boolean commitText(CharSequence text, int newCursorPosition) {
                inInternalImeDispatch = true;
                try {
                    if (imeCallback == null || text == null || text.length() == 0) {
                        if (imeCallback != null
                                && text != null
                                && text.length() == 0
                                && virtualInterceptedComposing != null
                                && !virtualInterceptedComposing.isEmpty()) {
                            int remainingCps =
                                    Character.codePointCount(
                                            virtualInterceptedComposing,
                                            0,
                                            virtualInterceptedComposing.length());
                            virtualInterceptedComposing = null;
                            lastShiftedComposingSource = null;
                            if (imeCallback.isRawModeActive()
                                    || imeCallback.peekChord().ctrlOrAltActive()) {
                                emitBackspaceBurstToPty(remainingCps);
                                return true;
                            }
                        }
                        virtualInterceptedComposing = null;
                        lastShiftedComposingSource = null;
                        return super.commitText(text, newCursorPosition);
                    }
                    String textStr = text.toString();

                    if (virtualInterceptedComposing != null) {
                        String prevComposed = virtualInterceptedComposing;
                        virtualInterceptedComposing = null;
                        if (textStr.equals(prevComposed)) {
                            return true;
                        }
                        int tailCp = matchSingleInsertedCodePoint(textStr, prevComposed);
                        if (tailCp >= 0) {
                            ModifierStateMachine.Chord tailPeek = imeCallback.peekChord();
                            if (imeCallback.isRawModeActive() || tailPeek.ctrlOrAltActive()) {
                                dispatchSingleCodePointWithChord(tailCp);
                                return true;
                            }
                            if (tailPeek.shift()) {
                                if (tailCp == '\n' || tailCp == '\r') {
                                    ModifierStateMachine.Chord chord =
                                            imeCallback.consumeChordForKeyDispatch();
                                    imeCallback.dispatchRawWire(
                                            TerminalKeyEncoder.encodeSpecialKey(
                                                    SpecialKey.ENTER,
                                                    chord,
                                                    imeCallback.isDecckm(),
                                                    imeCallback.kittyFlags()));
                                    return true;
                                }
                                int shiftedTail =
                                        TerminalKeyEncoder.applyUsQwertyShift(tailCp);
                                preArmComposingWord = null;
                                imeCallback.consumeChordForKeyDispatch();
                                return super.commitText(
                                        new String(Character.toChars(shiftedTail)),
                                        newCursorPosition);
                            }
                            return super.commitText(
                                    new String(Character.toChars(tailCp)), newCursorPosition);
                        }
                    }

                    if (lastShiftedComposingSource != null) {
                        String prevShifted = lastShiftedComposingSource;
                        lastShiftedComposingSource = null;
                        if (textStr.equals(prevShifted)) {
                            return true;
                        }
                        int tailCp = matchSingleInsertedCodePoint(textStr, prevShifted);
                        if (tailCp >= 0) {
                            ModifierStateMachine.Chord tailPeek = imeCallback.peekChord();
                            if (!imeCallback.isRawModeActive() && tailPeek.shift()) {
                                if (tailCp == '\n' || tailCp == '\r') {
                                    ModifierStateMachine.Chord chord =
                                            imeCallback.consumeChordForKeyDispatch();
                                    imeCallback.dispatchRawWire(
                                            TerminalKeyEncoder.encodeSpecialKey(
                                                    SpecialKey.ENTER,
                                                    chord,
                                                    imeCallback.isDecckm(),
                                                    imeCallback.kittyFlags()));
                                    return true;
                                }
                                int shiftedTail =
                                        TerminalKeyEncoder.applyUsQwertyShift(tailCp);
                                preArmComposingWord = null;
                                imeCallback.consumeChordForKeyDispatch();
                                return super.commitText(
                                        new String(Character.toChars(shiftedTail)),
                                        newCursorPosition);
                            }
                            return super.commitText(
                                    new String(Character.toChars(tailCp)), newCursorPosition);
                        }
                    }

                    ModifierStateMachine.Chord peek = imeCallback.peekChord();
                    boolean ptyBypass =
                            imeCallback.isRawModeActive() || peek.ctrlOrAltActive();
                    if (ptyBypass) {
                        int singleCp = extractSingleNewlyTypedCodePoint(text);
                        if (singleCp >= 0) {
                            dispatchSingleCodePointWithChord(singleCp);
                            return true;
                        }
                        if (imeCallback.isRawModeActive()
                                && !peek.anyActive()
                                && isSingleEmojiCluster(textStr)) {
                            preArmComposingWord = null;
                            clearActiveComposingSpansInPlace();
                            imeCallback.dispatchRawWire(textStr);
                            return true;
                        }
                        // ADV1-KEY-03 & ADV1-KEY-04: Multi-char paste (never fire bogus Ctrl+<lastChar>!)
                        preArmComposingWord = null;
                        clearActiveComposingSpansInPlace();
                        imeCallback.clearLatchedModifiers();
                        imeCallback.onPasteRequest(textStr);
                        return true;
                    }

                    if (textStr.length() > TerminalUiKit.LARGE_PASTE_CHAR_THRESHOLD
                            || countLines(textStr) > TerminalUiKit.LARGE_PASTE_LINE_THRESHOLD) {
                        virtualInterceptedComposing = null;
                        lastShiftedComposingSource = null;
                        preArmComposingWord = null;
                        clearActiveComposingSpansInPlace();
                        imeCallback.clearLatchedModifiers();
                        imeCallback.onPasteRequest(textStr);
                        return true;
                    }

                    // Dock Shift ONLY in ⏎ Line mode
                    if (peek.shift()) {
                        if ("\n".equals(textStr) || "\r".equals(textStr)) {
                            ModifierStateMachine.Chord chord =
                                    imeCallback.consumeChordForKeyDispatch();
                            imeCallback.dispatchRawWire(
                                    TerminalKeyEncoder.encodeSpecialKey(
                                            SpecialKey.ENTER,
                                            chord,
                                            imeCallback.isDecckm(),
                                            imeCallback.kittyFlags()));
                            return true;
                        }
                        int singleCp = extractSingleNewlyTypedCodePoint(text);
                        if (singleCp >= 0
                                && Character.codePointCount(text, 0, text.length()) == 1) {
                            int shiftedCp = TerminalKeyEncoder.applyUsQwertyShift(singleCp);
                            preArmComposingWord = null;
                            imeCallback.consumeChordForKeyDispatch();
                            return super.commitText(
                                    new String(Character.toChars(shiftedCp)),
                                    newCursorPosition);
                        }
                        // Disarm latched SHIFT• on multi-char IME word commit so it never stays stuck
                        preArmComposingWord = null;
                        imeCallback.clearLatchedModifiers();
                    }

                    return super.commitText(text, newCursorPosition);
                } finally {
                    inInternalImeDispatch = false;
                }
            }

            @Override
            public boolean setComposingText(CharSequence text, int newCursorPosition) {
                inInternalImeDispatch = true;
                try {
                    if (imeCallback == null || text == null || text.length() == 0) {
                        if (imeCallback != null && text != null && text.length() == 0) {
                            if (virtualInterceptedComposing != null
                                    && !virtualInterceptedComposing.isEmpty()) {
                                int remainingCps =
                                        Character.codePointCount(
                                                virtualInterceptedComposing,
                                                0,
                                                virtualInterceptedComposing.length());
                                virtualInterceptedComposing = null;
                                lastShiftedComposingSource = null;
                                if (imeCallback.isRawModeActive()
                                        || imeCallback.peekChord().ctrlOrAltActive()) {
                                    emitBackspaceBurstToPty(remainingCps);
                                    return true;
                                }
                            }
                            if (lastShiftedComposingSource != null
                                    && !lastShiftedComposingSource.isEmpty()) {
                                String prevShifted = lastShiftedComposingSource;
                                lastShiftedComposingSource = null;
                                if (!imeCallback.isRawModeActive()
                                        && imeCallback.peekChord().shift()) {
                                    int units = 0;
                                    for (int off = 0; off < prevShifted.length(); ) {
                                        int cp = prevShifted.codePointAt(off);
                                        off += Character.charCount(cp);
                                        units +=
                                                Character.charCount(
                                                        TerminalKeyEncoder.applyUsQwertyShift(
                                                                cp));
                                    }
                                    imeCallback.consumeChordForKeyDispatch();
                                    return super.deleteSurroundingText(units, 0);
                                }
                            }
                        }
                        virtualInterceptedComposing = null;
                        lastShiftedComposingSource = null;
                        return super.setComposingText(text, newCursorPosition);
                    }
                    String textStr = text.toString();
                    ModifierStateMachine.Chord peek = imeCallback.peekChord();
                    boolean ptyBypass =
                            imeCallback.isRawModeActive() || peek.ctrlOrAltActive();
                    if (ptyBypass) {
                        lastShiftedComposingSource = null;
                        if (textStr.equals(virtualInterceptedComposing)) {
                            return true;
                        }
                        int cp;
                        if (virtualInterceptedComposing != null) {
                            cp =
                                    matchSingleInsertedCodePoint(
                                            textStr, virtualInterceptedComposing);
                            if (cp < 0
                                    && matchSingleInsertedCodePoint(
                                                    virtualInterceptedComposing, textStr)
                                            >= 0) {
                                virtualInterceptedComposing = textStr;
                                emitBackspaceBurstToPty(1);
                                return true;
                            }
                        } else {
                            cp = matchSingleInsertedCodePoint(textStr, "");
                            if (cp < 0) {
                                cp = extractSingleNewlyTypedCodePoint(text);
                            }
                        }
                        if (cp >= 0) {
                            virtualInterceptedComposing = textStr;
                            dispatchSingleCodePointWithChord(cp);
                            return true;
                        }
                        if (imeCallback.isRawModeActive()
                                && !peek.anyActive()
                                && isSingleEmojiCluster(textStr)) {
                            virtualInterceptedComposing = textStr;
                            preArmComposingWord = null;
                            clearActiveComposingSpansInPlace();
                            imeCallback.dispatchRawWire(textStr);
                            return true;
                        }
                        // Multi-char paste via setComposingText: disarm latched modifiers & route to paste handler
                        virtualInterceptedComposing = null;
                        preArmComposingWord = null;
                        clearActiveComposingSpansInPlace();
                        imeCallback.clearLatchedModifiers();
                        imeCallback.onPasteRequest(textStr);
                        return true;
                    }

                    virtualInterceptedComposing = null;
                    if (textStr.length() > TerminalUiKit.LARGE_PASTE_CHAR_THRESHOLD
                            || countLines(textStr) > TerminalUiKit.LARGE_PASTE_LINE_THRESHOLD) {
                        lastShiftedComposingSource = null;
                        preArmComposingWord = null;
                        clearActiveComposingSpansInPlace();
                        imeCallback.clearLatchedModifiers();
                        imeCallback.onPasteRequest(textStr);
                        return true;
                    }

                    // ADV3-KEY-01 (TC11C): Progressive diff & shrink support for Shift LOCKED / LATCHED in ⏎ Line mode!
                    if (!imeCallback.isRawModeActive() && peek.shift()) {
                        if (textStr.equals(lastShiftedComposingSource)) {
                            return true;
                        }
                        if (lastShiftedComposingSource != null) {
                            int addedCp =
                                    matchSingleInsertedCodePoint(
                                            textStr, lastShiftedComposingSource);
                            if (addedCp >= 0) {
                                int shiftedCp =
                                        TerminalKeyEncoder.applyUsQwertyShift(addedCp);
                                lastShiftedComposingSource = textStr;
                                preArmComposingWord = null;
                                imeCallback.consumeChordForKeyDispatch();
                                return super.commitText(
                                        new String(Character.toChars(shiftedCp)),
                                        newCursorPosition);
                            }
                            int removedCp =
                                    matchSingleInsertedCodePoint(
                                            lastShiftedComposingSource, textStr);
                            if (removedCp >= 0) {
                                int shiftedRemoved =
                                        TerminalKeyEncoder.applyUsQwertyShift(removedCp);
                                lastShiftedComposingSource = textStr;
                                imeCallback.consumeChordForKeyDispatch();
                                return super.deleteSurroundingText(
                                        Character.charCount(shiftedRemoved), 0);
                            }
                        } else if (Character.codePointCount(text, 0, text.length()) == 1) {
                            int shiftedCp =
                                    TerminalKeyEncoder.applyUsQwertyShift(
                                            Character.codePointAt(text, 0));
                            lastShiftedComposingSource = textStr;
                            preArmComposingWord = null;
                            imeCallback.consumeChordForKeyDispatch();
                            return super.commitText(
                                    new String(Character.toChars(shiftedCp)),
                                    newCursorPosition);
                        } else {
                            // Multi-char composing word (e.g. glide typing) clears latched SHIFT•
                            preArmComposingWord = null;
                            imeCallback.clearLatchedModifiers();
                        }
                    }
                    lastShiftedComposingSource = null;

                    return super.setComposingText(text, newCursorPosition);
                } finally {
                    inInternalImeDispatch = false;
                }
            }

            @Override
            public boolean finishComposingText() {
                virtualInterceptedComposing = null;
                lastShiftedComposingSource = null;
                return super.finishComposingText();
            }

            @Override
            public boolean deleteSurroundingText(int beforeLength, int afterLength) {
                inInternalImeDispatch = true;
                try {
                    if (imeCallback != null && beforeLength > 0) {
                        virtualInterceptedComposing = null;
                        lastShiftedComposingSource = null;
                        ModifierStateMachine.Chord peek = imeCallback.peekChord();
                        Editable ed = getText();
                        boolean emptyDraft = ed == null || ed.length() == 0;
                        if (imeCallback.isRawModeActive()
                                || peek.ctrlOrAltActive()
                                || (peek.shift() && emptyDraft)) {
                            // ADV2-KEY-05: deleteSurroundingText uses UTF-16 code units; treat
                            // surrogate-pair beforeLength == 2 on empty buffer as 1 code-point backspace!
                            int cpBackspaces;
                            if (!emptyDraft) {
                                int cursor = Math.max(0, Selection.getSelectionStart(ed));
                                int start = Math.max(0, cursor - beforeLength);
                                cpBackspaces =
                                        cursor > start
                                                ? Character.codePointCount(ed, start, cursor)
                                                : (beforeLength == 2 ? 1 : beforeLength);
                            } else {
                                cpBackspaces = (beforeLength == 2) ? 1 : beforeLength;
                            }
                            emitBackspaceBurstToPty(cpBackspaces);
                            return true;
                        }
                        if (!imeCallback.isRawModeActive() && peek.shift() && !emptyDraft) {
                            imeCallback.consumeChordForKeyDispatch();
                            return super.deleteSurroundingText(beforeLength, afterLength);
                        }
                    }
                    return super.deleteSurroundingText(beforeLength, afterLength);
                } finally {
                    inInternalImeDispatch = false;
                }
            }

            @Override
            public boolean deleteSurroundingTextInCodePoints(
                    int beforeLength, int afterLength) {
                inInternalImeDispatch = true;
                try {
                    if (imeCallback != null && beforeLength > 0) {
                        virtualInterceptedComposing = null;
                        lastShiftedComposingSource = null;
                        ModifierStateMachine.Chord peek = imeCallback.peekChord();
                        boolean emptyDraft = getText() == null || getText().length() == 0;
                        if (imeCallback.isRawModeActive()
                                || peek.ctrlOrAltActive()
                                || (peek.shift() && emptyDraft)) {
                            emitBackspaceBurstToPty(beforeLength);
                            return true;
                        }
                        if (!imeCallback.isRawModeActive() && peek.shift() && !emptyDraft) {
                            imeCallback.consumeChordForKeyDispatch();
                            return super.deleteSurroundingTextInCodePoints(
                                    beforeLength, afterLength);
                        }
                    }
                    return super.deleteSurroundingTextInCodePoints(beforeLength, afterLength);
                } finally {
                    inInternalImeDispatch = false;
                }
            }

            @Override
            public boolean performEditorAction(int editorAction) {
                virtualInterceptedComposing = null;
                lastShiftedComposingSource = null;
                if (imeCallback != null) {
                    ModifierStateMachine.Chord peek = imeCallback.peekChord();
                    if (imeCallback.isRawModeActive() || peek.anyActive()) {
                        ModifierStateMachine.Chord chord =
                                imeCallback.consumeChordForKeyDispatch();
                        inInternalImeDispatch = true;
                        try {
                            imeCallback.dispatchRawWire(
                                    TerminalKeyEncoder.encodeSpecialKey(
                                            SpecialKey.ENTER,
                                            chord,
                                            imeCallback.isDecckm(),
                                            imeCallback.kittyFlags()));
                        } finally {
                            inInternalImeDispatch = false;
                        }
                        return true;
                    }
                    imeCallback.onLineSubmitAction();
                    return true;
                }
                return super.performEditorAction(editorAction);
            }

            @Override
            public boolean sendKeyEvent(KeyEvent event) {
                virtualInterceptedComposing = null;
                lastShiftedComposingSource = null;
                if (imeCallback != null && event != null && imeCallback.onKeyEvent(event)) {
                    return true;
                }
                return super.sendKeyEvent(event);
            }

            private void emitBackspaceBurstToPty(int count) {
                if (count <= 0) {
                    return;
                }
                int bounded = Math.min(count, 64);
                boolean decckm = imeCallback.isDecckm();
                int kitty = imeCallback.kittyFlags();
                // ADV2-KEY-05: Consume LATCHED chord strictly on index 0; use peekChord() for 1..count-1
                ModifierStateMachine.Chord firstChord =
                        imeCallback.consumeChordForKeyDispatch();
                String firstSeq =
                        TerminalKeyEncoder.encodeSpecialKey(
                                SpecialKey.BACKSPACE, firstChord, decckm, kitty);
                if (bounded == 1) {
                    imeCallback.dispatchRawWire(firstSeq);
                    return;
                }
                ModifierStateMachine.Chord repeatChord = imeCallback.peekChord();
                String repeatSeq =
                        TerminalKeyEncoder.encodeSpecialKey(
                                SpecialKey.BACKSPACE, repeatChord, decckm, kitty);
                StringBuilder sb =
                        new StringBuilder(
                                firstSeq.length() + repeatSeq.length() * (bounded - 1));
                sb.append(firstSeq);
                for (int i = 1; i < bounded; i++) {
                    sb.append(repeatSeq);
                }
                imeCallback.dispatchRawWire(sb.toString());
            }
        };
    }
}
