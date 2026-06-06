package com.github.grusu94.truststore;

import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugins.annotations.LifecyclePhase;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;
import org.apache.maven.project.MavenProject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.stream.Stream;

@Mojo(name = "build-truststore",
      defaultPhase = LifecyclePhase.GENERATE_RESOURCES,
      threadSafe = true
)
public class TruststoreMojo extends AbstractMojo {

    @Parameter(defaultValue = "${project}", readonly = true, required = true)
    private MavenProject project;

    @Parameter(property = "jib.base.image", required = true)
    private String baseImage;

    @Parameter(property = "jdk.cacerts.path", defaultValue = "/opt/java/openjdk/lib/security/cacerts")
    private String cacertsPath;

    @Parameter(property = "truststore.password", defaultValue = "changeit")
    private String password;

    @Override
    public void execute() throws MojoExecutionException {
        try {
            final Path pluginCertDir =
                    Paths.get(project.getBuild().getDirectory())
                            .resolve("certs");
            Files.createDirectories(pluginCertDir);

            final Path certDir = project.getBasedir().toPath().resolve("src/main/resources/certs");
            final Path output = Paths.get(project.getBuild().getDirectory()).resolve("truststore");
            Files.createDirectories(output);

            final Path cacerts = output.resolve("cacerts");

            extractBaseCacerts(baseImage, cacerts);

            try (Stream<Path> certs = Files.list(certDir)) {
                certs.filter(cert -> cert.toString().endsWith(".pem"))
                     .forEach(cert -> addCertToTruststore(cert, cacerts));
            }

            getLog().info("Truststore built successfully at: " + cacerts);

        } catch (Exception e) {
            throw new MojoExecutionException("Failed to build truststore", e);
        }
    }

    private void extractBaseCacerts(final String baseImage,
                                    final Path cacerts) {
        try {
            getLog().info("Extracting cacerts from base image: " + baseImage);
            final String containerId = runAndReturn("docker", "create", baseImage);
            runAndReturn("docker", "cp", containerId + ":" + cacertsPath, cacerts.toString());
            runAndReturn("docker", "rm", containerId);
        } catch (Exception e) {
            throw new RuntimeException("Failed to extract cacerts from base image: " + baseImage, e);
        }
    }

    private void addCertToTruststore(final Path cert,
                                     final Path cacerts) {
        try {
            getLog().info("Adding certificate to truststore: " + cert.getFileName());
            runAndReturn("keytool",
                    "-importcert",
                    "-noprompt",
                    "-alias", cert.getFileName().toString().replace(".pem", ""),
                    "-file", cert.toString(),
                    "-keystore", cacerts.toString(),
                    "-storepass", password);
        } catch (Exception e) {
            throw new RuntimeException("Failed to add certificate to truststore: " + cert.getFileName(), e);
        }
    }

    private String runAndReturn(final String... command) throws IOException, InterruptedException {
        final Process process = new ProcessBuilder(command).redirectErrorStream(true).start();

        int exitCode = process.waitFor();

        final String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();

        if (exitCode != 0) {
            throw new RuntimeException("Command failed with exit code " + exitCode + ": " + String.join(" ", command) + "\nOutput: " + output);
        }

        return output;
    }
}
