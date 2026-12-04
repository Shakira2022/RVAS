export const openapi = {
  openapi: "3.0.3",

  info: {
    title:
      "Residence Visitor Access - User/Auth Service API",
    version: "1.2.0",
    description:
      "Handles public student registration, email verification, JWT authentication, profile management, password changes and administrator-managed STUDENT/SECURITY accounts.",
  },

  servers: [
    {
      url: "http://localhost:4001",
      description:
        "Direct User Service development URL",
    },
    {
      url: "http://localhost:8080",
      description:
        "API Gateway URL",
    },
  ],

  components: {
    securitySchemes: {
      bearerAuth: {
        type: "http",
        scheme: "bearer",
        bearerFormat: "JWT",
      },
    },

    schemas: {
      User: {
        type: "object",
        properties: {
          id: {
            type: "string",
            format: "uuid",
          },
          fullName: {
            type: "string",
            example: "Muhle Mabunda",
          },
          email: {
            type: "string",
            format: "email",
          },
          role: {
            type: "string",
            enum: [
              "STUDENT",
              "SECURITY",
              "ADMIN",
            ],
          },
          residence: {
            type: "string",
            nullable: true,
            enum: [
              "Building A",
              "Building B",
              "Building C",
              null,
            ],
          },
          emailVerified: {
            type: "boolean",
          },
          createdAt: {
            type: "string",
            format: "date-time",
          },
          updatedAt: {
            type: "string",
            format: "date-time",
            nullable: true,
          },
        },
      },

      RegisterRequest: {
        type: "object",
        required: [
          "fullName",
          "email",
          "password",
          "confirmPassword",
          "residence",
        ],
        properties: {
          fullName: {
            type: "string",
            minLength: 2,
            maxLength: 120,
            example: "Student User",
          },
          email: {
            type: "string",
            format: "email",
            maxLength: 254,
            example: "student@example.com",
          },
          password: {
            type: "string",
            format: "password",
            minLength: 10,
            maxLength: 100,
            description:
              "Must include uppercase, lowercase, number and special character.",
            example: "StrongPassword123!",
          },
          confirmPassword: {
            type: "string",
            format: "password",
            example: "StrongPassword123!",
          },
          residence: {
            type: "string",
            enum: [
              "Building A",
              "Building B",
              "Building C",
            ],
            example: "Building A",
          },
        },
      },

      VerifyEmailRequest: {
        type: "object",
        required: ["token"],
        properties: {
          token: {
            type: "string",
          },
        },
      },

      LoginRequest: {
        type: "object",
        required: [
          "email",
          "password",
        ],
        properties: {
          email: {
            type: "string",
            format: "email",
          },
          password: {
            type: "string",
            format: "password",
          },
        },
      },

      LoginResponse: {
        type: "object",
        properties: {
          token: {
            type: "string",
          },
          user: {
            $ref:
              "#/components/schemas/User",
          },
        },
      },

      ProfileUpdateRequest: {
        type: "object",
        properties: {
          fullName: {
            type: "string",
            minLength: 2,
            maxLength: 120,
          },
          residence: {
            type: "string",
            description:
              "Students may update their residence. Security residence scope is administrator-managed.",
            enum: [
              "Building A",
              "Building B",
              "Building C",
            ],
          },
        },
      },

      ProfileUpdateResponse: {
        type: "object",
        properties: {
          token: {
            type: "string",
            description:
              "Refreshed JWT containing the current role/residence claims.",
          },
          user: {
            $ref:
              "#/components/schemas/User",
          },
        },
      },

      ChangePasswordRequest: {
        type: "object",
        required: [
          "currentPassword",
          "newPassword",
          "confirmPassword",
        ],
        properties: {
          currentPassword: {
            type: "string",
            format: "password",
          },
          newPassword: {
            type: "string",
            format: "password",
            minLength: 10,
            maxLength: 100,
            description:
              "Must include uppercase, lowercase, number and special character.",
          },
          confirmPassword: {
            type: "string",
            format: "password",
          },
        },
      },

      AdminCreateUserRequest: {
        type: "object",
        required: [
          "fullName",
          "email",
          "role",
          "residence",
        ],
        properties: {
          fullName: {
            type: "string",
            minLength: 2,
            maxLength: 120,
          },
          email: {
            type: "string",
            format: "email",
            maxLength: 254,
          },
          role: {
            type: "string",
            enum: [
              "STUDENT",
              "SECURITY",
            ],
          },
          residence: {
            type: "string",
            enum: [
              "Building A",
              "Building B",
              "Building C",
            ],
          },
        },
        description:
          "The administrator does not choose a password. RVAS generates a strong temporary password and emails it to the new user.",
      },

      AdminUpdateUserRequest: {
        type: "object",
        properties: {
          fullName: {
            type: "string",
            minLength: 2,
            maxLength: 120,
          },
          residence: {
            type: "string",
            enum: [
              "Building A",
              "Building B",
              "Building C",
            ],
          },
          role: {
            type: "string",
            enum: [
              "STUDENT",
              "SECURITY",
            ],
          },
        },
      },

      ErrorResponse: {
        type: "object",
        properties: {
          error: {
            type: "string",
          },
          message: {
            type: "string",
          },
        },
      },
    },
  },

  paths: {
    "/api/auth/register": {
      post: {
        summary:
          "Public student registration",
        description:
          "Creates an unverified STUDENT account and sends an email verification link. Public users cannot select SECURITY or ADMIN roles.",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/RegisterRequest",
              },
            },
          },
        },
        responses: {
          "201": {
            description:
              "Student created; verification email sent",
          },
          "400": {
            description:
              "Validation failed, including password confirmation/strength",
          },
          "409": {
            description:
              "Email already exists",
          },
          "502": {
            description:
              "Verification email could not be sent; account creation is rolled back",
          },
        },
      },
    },

    "/api/auth/verify-email": {
      post: {
        summary:
          "Verify a registered email address",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/VerifyEmailRequest",
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "Email verified",
          },
          "400": {
            description:
              "Invalid or expired verification token",
          },
        },
      },
    },

    "/api/auth/login": {
      post: {
        summary:
          "Login and receive JWT",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/LoginRequest",
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "Authentication successful",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/LoginResponse",
                },
              },
            },
          },
          "401": {
            description:
              "Invalid credentials",
          },
          "403": {
            description:
              "Email has not been verified",
          },
        },
      },
    },

    "/api/users/me": {
      get: {
        summary:
          "Get current user profile",
        security: [
          {
            bearerAuth: [],
          },
        ],
        responses: {
          "200": {
            description:
              "Current profile returned",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/User",
                },
              },
            },
          },
          "401": {
            description:
              "JWT required",
          },
        },
      },
      put: {
        summary:
          "Update current profile",
        description:
          "Email and role cannot be changed by the current user. Students may update residence; security residence scope remains administrator-managed.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/ProfileUpdateRequest",
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "Profile updated and refreshed JWT returned",
            content: {
              "application/json": {
                schema: {
                  $ref:
                    "#/components/schemas/ProfileUpdateResponse",
                },
              },
            },
          },
          "400": {
            description:
              "Validation failed",
          },
          "403": {
            description:
              "Attempt to self-change administrator-managed residence scope",
          },
        },
      },
    },

    "/api/users/me/password": {
      put: {
        summary:
          "Change current user's password",
        security: [
          {
            bearerAuth: [],
          },
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/ChangePasswordRequest",
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "Password changed successfully",
          },
          "400": {
            description:
              "Current password incorrect, confirmation mismatch, weak password or unchanged password",
          },
          "401": {
            description:
              "JWT required",
          },
        },
      },
    },

    "/api/users": {
      get: {
        summary:
          "List users (ADMIN)",
        security: [
          {
            bearerAuth: [],
          },
        ],
        responses: {
          "200": {
            description:
              "User list returned",
          },
          "403": {
            description:
              "Administrator role required",
          },
        },
      },
      post: {
        summary:
          "Create managed STUDENT or SECURITY account (ADMIN)",
        description:
          "Creates a pre-verified managed account. RVAS generates a random temporary password, stores only its bcrypt hash and emails the credentials to the new user. SECURITY users cannot self-register.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/AdminCreateUserRequest",
              },
            },
          },
        },
        responses: {
          "201": {
            description:
              "Managed account created and credentials email sent",
          },
          "400": {
            description:
              "Validation failed",
          },
          "403": {
            description:
              "Administrator role required",
          },
          "409": {
            description:
              "Email already exists",
          },
          "502": {
            description:
              "Credentials email failed; account creation is rolled back",
          },
        },
      },
    },

    "/api/users/{id}": {
      parameters: [
        {
          name: "id",
          in: "path",
          required: true,
          schema: {
            type: "string",
            format: "uuid",
          },
        },
      ],
      get: {
        summary:
          "Get user by ID (ADMIN)",
        security: [
          {
            bearerAuth: [],
          },
        ],
        responses: {
          "200": {
            description:
              "User returned",
          },
          "404": {
            description:
              "User not found",
          },
        },
      },
      put: {
        summary:
          "Update user role/profile (ADMIN)",
        security: [
          {
            bearerAuth: [],
          },
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                $ref:
                  "#/components/schemas/AdminUpdateUserRequest",
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "User updated",
          },
          "404": {
            description:
              "User not found",
          },
        },
      },
      delete: {
        summary:
          "Delete managed user (ADMIN)",
        description:
          "The current administrator and ADMIN accounts are protected from deletion through this endpoint.",
        security: [
          {
            bearerAuth: [],
          },
        ],
        responses: {
          "204": {
            description:
              "User deleted",
          },
          "400": {
            description:
              "Protected administrator account",
          },
          "404": {
            description:
              "User not found",
          },
        },
      },
    },
  },
} as const;
