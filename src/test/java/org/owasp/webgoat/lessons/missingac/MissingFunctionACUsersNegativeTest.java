/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.missingac;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.WithWebGoatUser;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/** Pruebas negativas del endpoint GET /access-control/users-admin-fix. */
class MissingFunctionACUsersNegativeTest extends LessonTest {

  private static final String ENDPOINT = "/access-control/users-admin-fix";

  @BeforeEach
  void setup() {
    // Con springSecurity() las peticiones pasan por los filtros de Spring Security.
    this.mockMvc = MockMvcBuilders.webAppContextSetup(this.wac).apply(springSecurity()).build();
  }

  @Test
  @DisplayName("Autenticación: sin sesión iniciada responde 401")
  void sinSesionRespondeNoAutorizado() throws Exception {
    mockMvc
        .perform(
            get(ENDPOINT)
                .contentType(MediaType.APPLICATION_JSON)
                .header("X-Requested-With", "XMLHttpRequest")
                .with(anonymous()))
        .andExpect(status().isUnauthorized());
  }

  @Test
  @WithWebGoatUser(username = "Tom")
  @DisplayName("Autorización: un usuario que no es administrador recibe 403")
  void usuarioNoAdministradorRecibeProhibido() throws Exception {
    mockMvc
        .perform(get(ENDPOINT).contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isForbidden());
  }

  @Test
  @WithWebGoatUser(username = "Jerry")
  @DisplayName("Validación de entradas: un contenido que no es JSON se rechaza con 415")
  void contenidoQueNoEsJsonSeRechaza() throws Exception {
    mockMvc
        .perform(get(ENDPOINT).contentType(MediaType.TEXT_PLAIN))
        .andExpect(status().isUnsupportedMediaType());
  }

  @Test
  @DisplayName("Manejo de errores: un usuario que no existe recibe 403, no un error 500")
  void usuarioInexistenteRecibeProhibidoSinError() throws Exception {
    // El usuario por defecto de las pruebas ("test") no existe en la tabla de la lección.
    mockMvc
        .perform(get(ENDPOINT).contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isForbidden());
  }
}
