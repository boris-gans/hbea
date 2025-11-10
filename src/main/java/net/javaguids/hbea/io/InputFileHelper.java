package net.javaguids.hbea.io;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public final class InputFileHelper {
    // Manages the inputs directory and offers convenience methods for listing and reading files.
    private final Path inputsDirectory;

    public InputFileHelper(Path inputsDirectory) {
        if (inputsDirectory == null) {
            throw new IllegalArgumentException("Inputs directory cannot be null.");
        }
        this.inputsDirectory = inputsDirectory;
        ensureDirectoryExists();
    }

    public List<Path> listInputFiles() {
        if (!Files.exists(inputsDirectory)) {
            return Collections.emptyList();
        }
        try (Stream<Path> stream = Files.list(inputsDirectory)) {
            return stream
                    .filter(path -> !Files.isDirectory(path))
                    .sorted(Comparator.comparing(Path::getFileName))
                    .collect(Collectors.toList());
        } catch (IOException ex) {
            throw new IllegalStateException("Unable to list input files.", ex);
        }
    }

    public String readFile(Path file) {
        if (file == null) {
            throw new IllegalArgumentException("File cannot be null.");
        }
        try {
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new IllegalStateException("Unable to read file: " + file.getFileName(), ex);
        }
    }

    private void ensureDirectoryExists() {
        try {
            Files.createDirectories(inputsDirectory);
        } catch (IOException ex) {
            throw new IllegalStateException("Unable to create inputs directory.", ex);
        }
    }
}
