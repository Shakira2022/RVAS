"use client";

import Link from "next/link";
import {
  usePathname,
  useRouter,
} from "next/navigation";

import {
  logout,
  useAuthUser,
  type UserRole,
} from "../lib/api";

type NavItem = {
  href: string;
  label: string;
};

function itemsForRole(
  role: UserRole
): NavItem[] {
  if (role === "STUDENT") {
    return [
      {
        href: "/dashboard",
        label: "Dashboard",
      },
      {
        href: "/visitors",
        label: "My Visitors",
      },
      {
        href: "/profile",
        label: "Profile",
      },
    ];
  }

  if (role === "SECURITY") {
    return [
      {
        href: "/dashboard",
        label: "Dashboard",
      },
      {
        href: "/visitors",
        label: "Visitor Approvals",
      },
      {
        href: "/security",
        label: "Access Control",
      },
      {
        href: "/soc",
        label: "SOC Console",
      },
      {
        href: "/profile",
        label: "Profile",
      },
    ];
  }

  return [
    {
      href: "/dashboard",
      label: "Dashboard",
    },
    {
      href: "/admin/users",
      label: "User Management",
    },
    {
      href: "/visitors",
      label: "Visitor Records",
    },
    {
      href: "/access-events",
      label: "Access Logs",
    },
    {
      href: "/profile",
      label: "Profile",
    },
  ];
}

function isActivePath(
  pathname: string,
  href: string
) {
  if (href === "/dashboard") {
    return pathname === href;
  }

  return (
    pathname === href ||
    pathname.startsWith(
      `${href}/`
    )
  );
}

export default function Nav() {
  const router =
    useRouter();

  const pathname =
    usePathname();

  const {
    user,
    ready,
  } = useAuthUser();

  const navItems =
    user
      ? itemsForRole(
          user.role
        )
      : [];

  function handleLogout() {
    logout();

    router.replace(
      "/login"
    );

    router.refresh();
  }

  return (
    <header className="topbar">
      <nav
        className="nav"
        aria-label="Primary navigation"
      >
        <Link
          className="brand"
          href={
            user
              ? "/dashboard"
              : "/"
          }
        >
          RVAS
        </Link>

        <div className="nav-scroll">
          <div className="links">
            {ready &&
              user &&
              navItems.map(
                (item) => (
                  <Link
                    key={item.href}
                    className={`nav-link${
                      isActivePath(
                        pathname,
                        item.href
                      )
                        ? " active"
                        : ""
                    }`}
                    href={item.href}
                  >
                    {item.label}
                  </Link>
                )
              )}
          </div>
        </div>

        <div className="nav-account">
          {ready && user ? (
            <>
              <span
                className="nav-user"
                title={user.email}
              >
                {user.email}
              </span>

              <button
                type="button"
                className="btn secondary small"
                onClick={handleLogout}
              >
                Logout
              </button>
            </>
          ) : null}

          {ready && !user ? (
            <div className="links auth-links">
              <Link
                className="nav-link"
                href="/login"
              >
                Login
              </Link>

              <Link
                className="nav-link"
                href="/register"
              >
                Register
              </Link>
            </div>
          ) : null}
        </div>
      </nav>
    </header>
  );
}
