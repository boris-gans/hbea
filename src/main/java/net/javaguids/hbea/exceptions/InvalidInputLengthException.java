package net.javaguids.hbea.exceptions;

//Custom exception thrown when input message length is too short

public class InvalidInputLengthException extends Exception{

    public InvalidInputLengthException(String message) {
        super(message);
    }

    public InvalidInputLengthException(String message, Throwable cause) {
        super(message, cause);
    }
}
