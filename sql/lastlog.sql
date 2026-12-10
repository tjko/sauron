/* lastlog table creation
 *
 * $Id:$
 */

/** lastlog table contains "lastlog" data of database users **/

CREATE TABLE lastlog (
	id		SERIAL PRIMARY KEY, /* unique ID */

	sid		INT NOT NULL, /* session ID */
	uid		INT NOT NULL, /* user ID */
	date	   	INT NOT NULL, /* date of record */
	state    	INT NOT NULL, /* record type: 
					  1=logged in
					  2=logged out 
					  3=idle timeout
					  4=reconnect  */
	ldate		INT DEFAULT -1, /* logout date */
	ip		INET,	        /* remote IP */
	host		TEXT		/* remote host */
);


/** login_failures contains failed web logins, used to limit password
    guessing (SAURON_LOGIN_MAX_FAILURES); rows older than
    SAURON_LOGIN_FAILURE_WINDOW are removed at the next failure **/

CREATE TABLE login_failures (
	id		SERIAL PRIMARY KEY, /* unique ID */
	username	TEXT NOT NULL, /* login name as typed */
	addr		TEXT NOT NULL, /* remote address */
	date		INT4 NOT NULL  /* time of the failed login */
);

CREATE INDEX login_failures_addr_index ON login_failures (addr,date);
CREATE INDEX login_failures_date_index ON login_failures (date);

