package net.javaguids.hbea.cipher;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class XorOperationTddTest {
    // TDD approach: specify XOR outcomes and failure modes before touching implementation details.
    private final HybridBlockCipher cipher = new HybridBlockCipher(32, 2);

    @Test
    @DisplayName("Given equal length bit arrays when xorBits invoked then bitwise XOR is produced")
    void givenEqualLengthArrays_whenXorBits_thenBitwiseResultReturned() throws Exception {
        int[] left = {1, 0, 1, 1};
        int[] right = {0, 1, 0, 1};
        int[] result = invokeXorBits(left, right);
        assertArrayEquals(new int[]{1, 1, 1, 0}, result, "XOR result must be computed bit by bit.");
    }

    @Test
    @DisplayName("Given mismatched bit array sizes when xorBits invoked then an exception surfaces")
    void givenMismatchedArrays_whenXorBits_thenExceptionRaised() {
        int[] left = {1, 0, 1};
        int[] right = {1};
        InvocationTargetException thrown = assertThrows(InvocationTargetException.class,
                () -> invokeXorBits(left, right), "Reflection should propagate the indexing error.");
        assertEquals(ArrayIndexOutOfBoundsException.class, thrown.getCause().getClass(),
                "Underlying cause clarifies the failure when inputs differ in length.");
    }

    private int[] invokeXorBits(int[] left, int[] right) throws Exception {
        Method method = HybridBlockCipher.class.getDeclaredMethod("xorBits", int[].class, int[].class);
        method.setAccessible(true);
        int[] cloneLeft = Arrays.copyOf(left, left.length);
        int[] cloneRight = Arrays.copyOf(right, right.length);
        return (int[]) method.invoke(cipher, cloneLeft, cloneRight);
    }
}
