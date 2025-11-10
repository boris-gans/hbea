package net.javaguids.hbea.message;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BasicMessageProcessorTddTest {
    // TDD focus: build expectations for how the message processor should pad and recover strings.
    private static final int BLOCK_SIZE = 32;
    private final MessageProcessor processor = new BasicMessageProcessor(BLOCK_SIZE);

    @Test
    @DisplayName("Given short input when prepared then it is padded up to the minimum block size")
    void givenShortMessage_whenPrepare_thenPadToMinimumBlock() {
        byte[] prepared = processor.prepareForEncryption("short msg");
        assertEquals(BLOCK_SIZE, prepared.length, "Short input must pad to exactly one block.");
        assertTrue(new String(prepared).startsWith("short msg"), "Content should remain intact before padding.");
    }

    @Test
    @DisplayName("Given empty input when prepared then one blank block is emitted")
    void givenEmptyInput_whenPrepare_thenReturnBlankBlock() {
        byte[] prepared = processor.prepareForEncryption("");
        assertEquals(BLOCK_SIZE, prepared.length, "Empty input should still produce one block.");
        for (byte b : prepared) {
            assertEquals(' ', b, "Padding bytes default to spaces for blank input.");
        }
    }

    @Test
    @DisplayName("Given long input when prepared then multiple padded blocks are produced and recoverable")
    void givenLongInput_whenPrepare_thenMultipleBlocksCreated() {
        String longMessage = "This message is deliberately longer than thirty-two bytes.";
        byte[] prepared = processor.prepareForEncryption(longMessage);
        assertEquals(64, prepared.length, "Message should span exactly two blocks after padding.");

        String recovered = processor.recoverPlaintext(prepared);
        assertEquals(longMessage, recovered, "Recover should strip trailing padding and match the original input.");
    }
}
