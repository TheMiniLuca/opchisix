import org.springframework.boot.gradle.tasks.run.BootRun

plugins {
    java
    id("org.springframework.boot") version "4.0.0"
    id("io.spring.dependency-management") version "1.1.7"
}

group = "io.github.theminiluca.opchisix"
version = "0.0.1-SNAPSHOT"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.springframework.boot:spring-boot-starter-thymeleaf")
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.boot:spring-boot-starter-oauth2-client")
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("org.springframework.boot:spring-boot-starter-data-jpa")
    runtimeOnly("com.h2database:h2")
    testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<Test> {
    useJUnitPlatform()
}

// Custom tasks for running with specific profiles
tasks.register<BootRun>("bootDevRun") {
    group = "application"
    description = "Runs the application with the 'dev' profile"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("io.github.theminiluca.opchisix.BackendApplication")
    args("--spring.profiles.active=dev")
}

tasks.register<BootRun>("bootProdRun") {
    group = "application"
    description = "Runs the application with the 'prod' profile"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("io.github.theminiluca.opchisix.BackendApplication")
    args("--spring.profiles.active=prod")
}
