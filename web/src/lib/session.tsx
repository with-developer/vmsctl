import { createContext, useContext } from "react";
import type { Session } from "./types";

/** The token this page acts with and what it may do (GET /api/v1/session), as it was when the page was opened. It decides only what is
 * offered: the server checks every request. */
export const SessionContext = createContext<Session>({ authenticated: false });

export const useSession = () => useContext(SessionContext);
